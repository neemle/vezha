// VEZHA-37: alert rules, groups and incidents (slice H5).

use crate::alert_eval::group_name::{
    GROUP_NAME_MAX_CHARS, group_name_too_long, group_name_unstorable,
};
use crate::*;
use vezha_domain::alert_rule::{
    ALERT_COOLDOWN_MAX_SECONDS, ALERT_COOLDOWN_MIN_SECONDS, AlertLevel, AlertRuleCreateFields,
    AlertRuleError, AlertRuleInput, AlertRuleUpdateFields, AlertThresholds, StoredAlertRuleFields,
    validate_alert_rule_metric,
};
use vezha_domain::alerting_catalog::KeyRefusal;
use vezha_domain::entities::AlertRule;

// VEZHA-34 D3b: the input rules of an alert-rule create and update live in `vezha_domain::alert_rule`; this file keeps
// the request bodies, the mapping of each refusal to the 400 it always was, and the order of the checks of a route.

/// The one place a refusal of the alert-rule input rules becomes an HTTP answer: the code and the text each
/// [`AlertRuleError`] had when the validators lived here. Every text names the field and never repeats what the caller
/// sent (the wire names `warnEnabled` .. are the API's, the domain only knows the level).
///
/// | variant | code | text |
/// | --- | --- | --- |
/// | `UnknownComparator` | `0x00050020` | `comparator must be one of: Above, above, Below, below` |
/// | `CooldownOutOfRange` | `0x00050021` | `cooldownSeconds must be between 1 and 86400` |
/// | `ThresholdRequired(Warning)` | `0x00050022` | `warnThreshold is required when warnEnabled is true` |
/// | `ThresholdRequired(Critical)` | `0x00050022` | `critThreshold is required when critEnabled is true` |
/// | `WarningUnreachable` | `0x00050025` | `warnThreshold must be below critThreshold for an Above rule and above critThreshold for a Below rule when both levels are enabled` |
fn alert_rule_refusal(error: AlertRuleError) -> ApiError {
    match error {
        AlertRuleError::UnknownComparator => ApiError::bad_request(
            0x00050020,
            format!(
                "comparator must be one of: {}",
                vezha_domain::alerting::Comparator::spellings()
            ),
        ),
        AlertRuleError::CooldownOutOfRange => ApiError::bad_request(
            0x00050021,
            format!(
                "cooldownSeconds must be between {ALERT_COOLDOWN_MIN_SECONDS} and \
                 {ALERT_COOLDOWN_MAX_SECONDS}"
            ),
        ),
        AlertRuleError::ThresholdRequired(level) => {
            let (enabled_field, threshold_field) = match level {
                AlertLevel::Warning => ("warnEnabled", "warnThreshold"),
                AlertLevel::Critical => ("critEnabled", "critThreshold"),
            };
            ApiError::bad_request(
                0x00050022,
                format!("{threshold_field} is required when {enabled_field} is true"),
            )
        }
        AlertRuleError::WarningUnreachable => ApiError::bad_request(
            0x00050025,
            "warnThreshold must be below critThreshold for an Above rule and above critThreshold \
             for a Below rule when both levels are enabled",
        ),
    }
}

/// The 400 of a metric key the catalog does not offer for alerting (VEZHA-208 S11a). Neither text repeats the key.
///
/// | refusal | code | text |
/// | --- | --- | --- |
/// | `NotAlertable` | `0x00050026` | `metricKey is not offered for alert rules: the agent collects it less often than every second and it is not marked alertable` |
/// | `Unknown` | `0x00050027` | `metricKey is not a metric the alert rule catalog knows` (only under a catalog that refuses unknown keys) |
pub(crate) fn metric_key_refusal(refusal: KeyRefusal) -> ApiError {
    match refusal {
        KeyRefusal::NotAlertable(_) => ApiError::bad_request(
            0x00050026,
            "metricKey is not offered for alert rules: the agent collects it less often than every \
             second and it is not marked alertable",
        ),
        KeyRefusal::Unknown => ApiError::bad_request(
            0x00050027,
            "metricKey is not a metric the alert rule catalog knows",
        ),
    }
}

/// [`vezha_domain::alert_rule::validate_alert_rule_input`] (VEZHA-107) with its refusals as the 400 of the routes.
pub(crate) fn validate_alert_rule_input(input: &AlertRuleInput<'_>) -> Result<(), ApiError> {
    vezha_domain::alert_rule::validate_alert_rule_input(input).map_err(alert_rule_refusal)
}

/// [`vezha_domain::alert_rule::validate_alert_rule_threshold_order`] (VEZHA-115) with its refusal as the 400 of the
/// routes. `stored` is the rule being updated (`None` on create).
pub(crate) fn validate_alert_rule_threshold_order(
    after: AlertThresholds,
    stored: Option<AlertThresholds>,
) -> Result<(), ApiError> {
    vezha_domain::alert_rule::validate_alert_rule_threshold_order(after, stored)
        .map_err(alert_rule_refusal)
}

/// The fields of a create request the domain rules read.
fn alert_rule_create_fields(payload: &CreateAlertRuleRequest) -> AlertRuleCreateFields<'_> {
    AlertRuleCreateFields {
        comparator: payload.comparator.as_str(),
        warn_enabled: payload.warn_enabled,
        warn_threshold: payload.warn_threshold,
        crit_enabled: payload.crit_enabled,
        crit_threshold: payload.crit_threshold,
        cooldown_seconds: payload.cooldown_seconds,
    }
}

/// The fields of an update request the domain rules read.
fn alert_rule_update_fields(payload: &UpdateAlertRuleRequest) -> AlertRuleUpdateFields<'_> {
    AlertRuleUpdateFields {
        comparator: payload.comparator.as_deref(),
        warn_enabled: payload.warn_enabled,
        warn_threshold: payload.warn_threshold,
        crit_enabled: payload.crit_enabled,
        crit_threshold: payload.crit_threshold,
        cooldown_seconds: payload.cooldown_seconds,
    }
}

/// The fields of the stored rule an update is merged with.
fn stored_alert_rule_fields(rule: &AlertRule) -> StoredAlertRuleFields<'_> {
    StoredAlertRuleFields {
        comparator: rule.comparator.as_str(),
        warn_enabled: rule.warn_enabled,
        warn_threshold: rule.warn_threshold,
        crit_enabled: rule.crit_enabled,
        crit_threshold: rule.crit_threshold,
    }
}

/// Every body check of an alert-rule UPDATE, in one place so the two storage paths can not
/// drift: the dimension filter (VEZHA-109), then [`validate_alert_rule_input`] (VEZHA-107), then
/// the order of the thresholds of the rule as it will be stored (VEZHA-115).
/// Called only after the 404 and 403 gates, so a caller who may not touch the rule is never told
/// what is wrong with the body. `stored` is the rule as it is stored now.
pub(crate) fn validate_alert_rule_update(
    payload: &UpdateAlertRuleRequest,
    stored: &AlertRule,
) -> Result<(), ApiError> {
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    let request = alert_rule_update_fields(payload);
    let stored_fields = stored_alert_rule_fields(stored);
    validate_alert_rule_input(&AlertRuleInput::for_update(
        &request,
        stored.warn_enabled,
        stored.crit_enabled,
    ))?;
    validate_alert_rule_threshold_order(
        AlertThresholds::after_update(&request, &stored_fields),
        Some(AlertThresholds::of_rule(&stored_fields)),
    )?;
    validate_alert_rule_metric(
        payload.metric_key.as_deref(),
        Some(stored.metric_key.as_str()),
    )
    .map_err(metric_key_refusal)
}

/// Every body check of an alert-rule CREATE, in the order the route ran them inline before VEZHA-34 D3b
/// (extracted so the checks have one entry point, as the update has): the dimension filter (VEZHA-109),
/// then [`validate_alert_rule_input`] (VEZHA-107), then the order of the thresholds (VEZHA-115). Runs
/// before any lookup.
pub(crate) fn validate_alert_rule_create(payload: &CreateAlertRuleRequest) -> Result<(), ApiError> {
    reject_malformed_dimension_filter(payload.dimension_filter_json.as_deref())?;
    let fields = alert_rule_create_fields(payload);
    validate_alert_rule_input(&AlertRuleInput::for_create(&fields))?;
    validate_alert_rule_threshold_order(AlertThresholds::of_create(&fields), None)?;
    validate_alert_rule_metric(Some(payload.metric_key.as_str()), None).map_err(metric_key_refusal)
}

/// The refusal of a `groupId` that is not a group of the rule's cluster (VEZHA-108): one code and
/// one text for a group that does not exist and for a group of another cluster, so the answer
/// never tells a caller whether a group id exists in a cluster that is not theirs. The text
/// does not repeat the id.
pub(crate) fn alert_rule_group_refusal() -> ApiError {
    ApiError::bad_request(0x00050023, "groupId must be a group of this cluster")
}

/// The refusal of a group `name` of more than [`GROUP_NAME_MAX_CHARS`] characters on create and on rename (AUDIT-3): the name is part of the
/// subject and the body of every notice of the group. The text does not repeat the name. A name stored before this bound stays as it is and
/// is cut for display in the notice (`alert_eval::group_name::display_group_name`).
pub(crate) fn alert_group_name_refusal() -> ApiError {
    ApiError::bad_request(
        codes::ERR_GROUP_NAME_INVALID,
        format!("name must be at most {GROUP_NAME_MAX_CHARS} characters"),
    )
}

/// The refusal of a group `name` Postgres cannot store (a NUL, AUDIT-4), the same 400 and code as the bound; the text does not repeat the name.
/// Like the bound it is answered AFTER the role gate and the 404, so that a caller who may not write, and an unknown id, never see it.
pub(crate) fn alert_group_name_unstorable_refusal() -> ApiError {
    ApiError::bad_request(
        codes::ERR_GROUP_NAME_INVALID,
        "name must not contain a NUL character",
    )
}

/// The refusal of a `targetUserId` that is not a member of the rule's cluster (VEZHA-108); the
/// text does not repeat the id.
pub(crate) fn alert_rule_target_refusal() -> ApiError {
    ApiError::bad_request(0x00050024, "targetUserId must be a member of this cluster")
}

/// What an alert-rule UPDATE does with a reference (`groupId`, `targetUserId`): the outer `None`
/// is "not in the request" (keep the stored value), `Some(None)` is an explicit `null` (clear it),
/// `Some(Some(id))` is a new value (VEZHA-119).
pub(crate) type ReferenceChange = Option<Option<Uuid>>;

/// The `groupId` and `targetUserId` of an alert-rule UPDATE as uuids; a value that is no uuid
/// (an empty text included) is the same `invalid uuid` 400 the create route answers.
pub(crate) fn parse_alert_rule_update_references(
    payload: &UpdateAlertRuleRequest,
) -> Result<(ReferenceChange, ReferenceChange), ApiError> {
    let parse = |field: &Option<Option<String>>| -> Result<ReferenceChange, ApiError> {
        field
            .as_ref()
            .map(|value| value.as_deref().map(parse_uuid).transpose())
            .transpose()
    };
    Ok((parse(&payload.group_id)?, parse(&payload.target_user_id)?))
}

/// VEZHA-108, database store: a rule of `cluster_id` may only name a group of that cluster
/// (`0x00050023`, the group first) and a target user who is a member of it (`0x00050024`).
/// The membership is [`alert_eval::target_may_be_notified`], the very check the dispatch makes
/// when the rule fires (owner, member, access-grant holder, platform admin), so a target this
/// accepts is a target the dispatch will notify. Absent references are not looked at. Runs after
/// the access gates and before anything is written.
pub(crate) async fn check_alert_rule_references_db(
    client: &tokio_postgres::Client,
    cluster_id: Uuid,
    group_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if let Some(group_id) = group_id {
        let group = client
            .query_opt(
                "SELECT 1 FROM alert_rule_groups WHERE id = $1 AND cluster_id = $2",
                &[&group_id, &cluster_id],
            )
            .await
            .map_err(|err| db_error("failed to check the alert rule group", err))?;
        if group.is_none() {
            return Err(alert_rule_group_refusal());
        }
    }
    if let Some(target) = target_user_id {
        let member = alert_eval::target_may_be_notified(client, cluster_id, target)
            .await
            .map_err(|err| db_error("failed to check the alert rule target", err))?;
        if !member {
            return Err(alert_rule_target_refusal());
        }
    }
    Ok(())
}

/// VEZHA-33 D1 TL-notes (finding 1): takes a `FOR KEY SHARE` lock on the CLUSTER row, as the first
/// lock of a rule write that also locks a group (`lock_alert_rule_group`), and answers whether the
/// cluster is still there. The order is the one of the cascade of a cluster delete: cluster, then its
/// groups and rules. Group first and cluster last (the rule row's own foreign key) was the opposite
/// order and ended in a database deadlock against a cluster delete. A cluster delete now waits for
/// the rule transaction (it needs the row exclusively), and no cycle is left.
pub(crate) async fn lock_alert_rule_cluster(
    tx: &tokio_postgres::Transaction<'_>,
    cluster_id: Uuid,
) -> Result<bool, ApiError> {
    let cluster = tx
        .query_opt(
            "SELECT 1 FROM clusters WHERE id = $1 FOR KEY SHARE",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to lock the alert rule cluster", err))?;
    Ok(cluster.is_some())
}

/// VEZHA-33 D1 QA fix (finding 1): takes a `FOR KEY SHARE` lock on the group row INSIDE the
/// transaction that writes a rule naming it, and answers whether the group (of this cluster) is
/// still there. The group delete takes the same row `FOR UPDATE` before it detaches the rules, so
/// the delete and the rule write are ordered by the row: no rule is ever committed with the id of
/// a group the delete had already finished with (there is no foreign key on `alert_rules.group_id`).
/// `KEY SHARE` and not `SHARE`: a rename or a channel edit of the group (`UPDATE` of non-key
/// columns) does not wait for it.
pub(crate) async fn lock_alert_rule_group(
    tx: &tokio_postgres::Transaction<'_>,
    group_id: Uuid,
    cluster_id: Uuid,
) -> Result<bool, ApiError> {
    let group = tx
        .query_opt(
            "SELECT 1 FROM alert_rule_groups WHERE id = $1 AND cluster_id = $2 FOR KEY SHARE",
            &[&group_id, &cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to lock the alert rule group", err))?;
    Ok(group.is_some())
}

/// Reject a malformed `dimensionFilterJson` with a 400 (VEZHA-109), for the create and the
/// update route alike. A filter that does not parse used to be stored and then matched every
/// label set. The message is a fixed reason and never echoes the filter. On create it runs
/// before any lookup; on update it runs
/// after the 404 / 403 gates with the rest of the body checks (VEZHA-107 TL).
pub(crate) fn reject_malformed_dimension_filter(filter: Option<&str>) -> Result<(), ApiError> {
    match filter.map(vezha_domain::alerting_filter::validate_dimension_filter) {
        Some(Err(reason)) => Err(ApiError::bad_request(
            0x0005001F,
            format!("invalid dimensionFilterJson: it {reason}"),
        )),
        _ => Ok(()),
    }
}

// The audit rows of the writes of alert rules, rule groups and process favourites (VEZHA-106).
//
// Every successful write is ONE statement that also writes its audit row, the shape of
// `ACKNOWLEDGE_INCIDENT_SQL` (VEZHA-124): the write is a data-modifying CTE and the
// `audit_log` row reads FROM its `RETURNING`, so the row exists if and only if the write
// changed a row (nothing for a refusal, a 404, a lost race, an `ON CONFLICT DO NOTHING`
// duplicate). The pool shares one connection and runs no transactions, so a second statement
// could not give "exactly one row" atomically. Policy on audit failure, as for acknowledge: a
// failing audit insert fails the statement, so the caller gets the 500 of the write and
// nothing was written (a retry is safe); it is not counted in `audit_write_failures`.
//
// The row carries the cluster STORED on the written row (never the path's), the actor, the
// target id as `resource_id`, the client address (`extract_client_ip`, as acknowledge) and a
// fixed detail of at most 64 characters (`left(.., 64)`): the metric key of a rule, the name
// of a group or the display name of a favourite; never a channel config, a threshold, a
// filter, a command line pattern or the body. The action is free text in the column (no CHECK,
// no enum anywhere: the list route returns it verbatim, old rows are untouched), so the
// values are additive: `CreateAlertRule` (the fixture's), `UpdateAlertRule`,
// `DeleteAlertRule`, `CreateAlertRuleGroup`, `UpdateAlertRuleGroup`, `DeleteAlertRuleGroup`,
// `CreateProcessFavorite`, `DeleteProcessFavorite`.

/// `$1`..`$15` as the former INSERT, `$16` the client address (or NULL). Returns the number of
/// rows written (`1`).
pub(crate) const CREATE_ALERT_RULE_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO alert_rules \
  (id, user_id, cluster_id, metric_key, dimension_filter_json, comparator, \
   warn_enabled, warn_threshold, crit_enabled, crit_threshold, \
   cooldown_seconds, channels_json, target_user_id, group_id, created_at) \
  VALUES ($1, $2, $3, $4, $5, $6, $7, ($8::TEXT)::NUMERIC, $9, \
          ($10::TEXT)::NUMERIC, $11, $12, $13, $14, $15) \
  RETURNING id, user_id, cluster_id, metric_key \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateAlertRule', 'AlertRule', ins.id, \
         jsonb_build_object('metric', left(ins.metric_key, 64)), $16::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// The update of a rule: `$1` the rule, the SET list of the route's own parameters, then the
/// actor (`$actor_param`) and the client address (`$ip_param`). Written once the SET list is
/// not empty (an empty one writes nothing, so no row).
pub(crate) fn alert_rule_update_sql(set_clauses: &str, actor_param: u32, ip_param: u32) -> String {
    format!(
        "WITH upd AS ( \
           UPDATE alert_rules SET {set_clauses} WHERE id = $1 \
           RETURNING id, cluster_id, metric_key \
         ), audit AS ( \
           INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
           SELECT gen_random_uuid(), upd.cluster_id, ${actor_param}::uuid, 'UpdateAlertRule', 'AlertRule', upd.id, \
                  jsonb_build_object('metric', left(upd.metric_key, 64)), ${ip_param}::text \
           FROM upd \
           RETURNING id \
         ) \
         SELECT count(*)::bigint AS written FROM audit"
    )
}

/// `$1` the rule, `$2` the actor, `$3` the client address.
pub(crate) const DELETE_ALERT_RULE_SQL: &str = "\
WITH del AS ( \
  DELETE FROM alert_rules WHERE id = $1::uuid \
  RETURNING id, cluster_id, metric_key \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteAlertRule', 'AlertRule', del.id, \
         jsonb_build_object('metric', left(del.metric_key, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// `$1`..`$6` the group (id, user, cluster, name, cooldown, channels), `$7` the client address.
pub(crate) const CREATE_ALERT_RULE_GROUP_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds, channels_json) \
  VALUES ($1, $2, $3, $4, $5, $6) \
  RETURNING id, user_id, cluster_id, name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateAlertRuleGroup', 'AlertRuleGroup', ins.id, \
         jsonb_build_object('name', left(ins.name, 64)), $7::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// `$1` the group, `$2` name, `$3` cooldown, `$4` set channels, `$5` channels, `$6` the actor,
/// `$7` the client address. Returns the updated group row (the audit row is written from it).
/// A body that changes nothing (no name, no cooldown, no channels key: the UPDATE then only
/// rewrites the row with its own values) is a no-op and writes no audit row, as an empty update
/// of a rule writes no statement at all.
pub(crate) const UPDATE_ALERT_RULE_GROUP_SQL: &str = "\
WITH upd AS ( \
  UPDATE alert_rule_groups SET \
      name = COALESCE($2, name), \
      cooldown_seconds = COALESCE($3, cooldown_seconds), \
      channels_json = CASE WHEN $4::BOOLEAN THEN $5::TEXT ELSE channels_json END \
  WHERE id = $1 \
  RETURNING id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $6::uuid, 'UpdateAlertRuleGroup', 'AlertRuleGroup', upd.id, \
         jsonb_build_object('name', left(upd.name, 64)), $7::text \
  FROM upd \
  WHERE $2::text IS NOT NULL OR $3::int IS NOT NULL OR $4::boolean \
  RETURNING id \
) \
SELECT id, user_id, cluster_id, name, cooldown_seconds, channels_json, created_at FROM upd";

/// `$1` the group, `$2` the actor, `$3` the client address.
pub(crate) const DELETE_ALERT_RULE_GROUP_SQL: &str = "\
WITH del AS ( \
  DELETE FROM alert_rule_groups WHERE id = $1::uuid \
  RETURNING id, cluster_id, name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteAlertRuleGroup', 'AlertRuleGroup', del.id, \
         jsonb_build_object('name', left(del.name, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

pub(crate) async fn create_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<AlertRuleResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    // Before any lookup (VEZHA-107, VEZHA-109).
    validate_alert_rule_create(&payload)?;

    // the cluster and the gate first, both on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool
    // is held while they wait)
    cluster_owner_for_route(&state, cluster_id, "failed to load cluster for alert rule")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00050001, "cluster not found"))?;

    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x00050002,
            "cluster access denied",
        ));
    }

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    ensure_legacy_user_row(client, state.ports.accounts.as_ref(), auth.user_id).await?;
    let target_user_id = payload
        .target_user_id
        .as_deref()
        .map(parse_uuid)
        .transpose()?;
    let group_id = payload.group_id.as_deref().map(parse_uuid).transpose()?;
    check_alert_rule_references_db(client, cluster_id, group_id, target_user_id).await?;
    let rule = AlertRule {
        id: Uuid::new_v4(),
        user_id: auth.user_id,
        cluster_id,
        metric_key: payload.metric_key,
        dimension_filter_json: payload.dimension_filter_json,
        comparator: payload.comparator,
        warn_enabled: payload.warn_enabled,
        warn_threshold: payload.warn_threshold.unwrap_or(0),
        crit_enabled: payload.crit_enabled,
        crit_threshold: payload.crit_threshold.unwrap_or(0),
        cooldown_seconds: payload.cooldown_seconds.unwrap_or(300),
        channels_json: payload.channels_json,
        target_user_id,
        group_id,
        created_at: datetime::now(),
    };
    let warn_threshold_text = rule.warn_threshold.to_string();
    let crit_threshold_text = rule.crit_threshold.to_string();

    let client_ip = extract_client_ip(&headers);
    // VEZHA-33 D1 QA fix (finding 1): the group the rule names is locked (FOR KEY SHARE) in the
    // transaction of the INSERT, and the group delete takes the row FOR UPDATE before it detaches
    // the rules: a delete that commits first is seen here (the group is gone: the one refusal of
    // an unknown group), a delete that comes later waits for this commit and detaches the new rule.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|err| db_error("failed to begin the alert rule create", err))?;
    if let Some(group_id) = rule.group_id {
        // VEZHA-33 D1 TL-notes (finding 1): cluster first, then group (the order of a cluster delete)
        if !lock_alert_rule_cluster(&tx, cluster_id).await? {
            let _ = tx.rollback().await;
            return Err(ApiError::not_found(0x00050001, "cluster not found"));
        }
        if !lock_alert_rule_group(&tx, group_id, cluster_id).await? {
            let _ = tx.rollback().await;
            return Err(alert_rule_group_refusal());
        }
    }
    tx.execute(
        CREATE_ALERT_RULE_SQL,
        &[
            &rule.id,
            &rule.user_id,
            &rule.cluster_id,
            &rule.metric_key,
            &rule.dimension_filter_json,
            &rule.comparator,
            &rule.warn_enabled,
            &warn_threshold_text,
            &rule.crit_enabled,
            &crit_threshold_text,
            &rule.cooldown_seconds,
            &rule.channels_json,
            &rule.target_user_id,
            &rule.group_id,
            &rule.created_at,
            &client_ip,
        ],
    )
    .await
    .map_err(|err| db_error("failed to create alert rule", err))?;
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit the alert rule create", err))?;
    // the evaluator of this node sees the new rule at once (VEZHA-114)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), rule.cluster_id).await;

    let response = alert_rule_to_response(&rule);
    Ok((StatusCode::CREATED, Json(response)))
}

pub(crate) async fn list_my_alert_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AlertRuleResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT * FROM alert_rules WHERE user_id = $1 ORDER BY created_at ASC",
            &[&auth.user_id],
        )
        .await
        .map_err(|err| db_error("failed to list alert rules", err))?;

    let rules = rows
        .iter()
        .map(alert_rule_from_row)
        .map(|rule| alert_rule_to_response(&rule))
        .collect();
    Ok(Json(rules))
}

/// The row the answer of `update_alert_rule` is built from: on the transaction of the UPDATE when
/// the request wrote, on the pool's connection when it did not (one statement either way).
pub(crate) async fn load_updated_alert_rule_row(
    client: &impl tokio_postgres::GenericClient,
    rule_id: Uuid,
) -> Result<tokio_postgres::Row, ApiError> {
    client
        .query_one("SELECT * FROM alert_rules WHERE id = $1", &[&rule_id])
        .await
        .map_err(|err| db_error("failed to load updated alert rule", err))
}

pub(crate) async fn update_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, rule_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateAlertRuleRequest>,
) -> Result<Json<AlertRuleResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let rule_id = parse_uuid(&rule_id)?;

    // The stored rule is read on a connection that goes back BEFORE the ownership gate (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no
    // connection of the in-tree pool is held while the gate waits for the directory pool); the references and the write take a
    // connection after it.
    let existing_rule = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        let existing = read_client
            .query_opt("SELECT * FROM alert_rules WHERE id = $1", &[&rule_id])
            .await
            .map_err(|err| db_error("failed to load alert rule", err))?;
        let Some(existing) = existing else {
            return Err(ApiError::not_found(0x00050005, "alert rule not found"));
        };
        alert_rule_from_row(&existing)
    };
    // VEZHA-121: a rule of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, existing_rule.cluster_id, || {
        ApiError::not_found(0x00050005, "alert rule not found")
    })?;

    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(
        &state,
        existing_rule.cluster_id,
        existing_rule.user_id,
        &auth,
        || {
            ApiError::forbidden(
                codes::ERR_ALERT_RULE_UPDATE_DENIED,
                "alert rule update denied",
            )
        },
    )
    .await?;
    // After the access check, on the request merged with the stored flags; nothing is
    // written before it passes (VEZHA-107).
    validate_alert_rule_update(&payload, &existing_rule)?;
    // The references of the request, against the cluster the STORED rule belongs to
    // (VEZHA-108); nothing is written before they pass. A groupId that is the one the rule
    // already stores is not looked at: the edit form re-sends it, and a rule stored before
    // the check (a foreign or dangling group) would otherwise never be editable again.
    // A `null` clears and has nothing to check; a new non-empty value is checked as on create.
    let (group_change, target_change) = parse_alert_rule_update_references(&payload)?;
    let group_to_check = group_change
        .flatten()
        .filter(|group| existing_rule.group_id != Some(*group));
    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    check_alert_rule_references_db(
        client,
        existing_rule.cluster_id,
        group_to_check,
        target_change.flatten(),
    )
    .await?;

    let mut set_clauses = Vec::new();
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
        vec![Box::new(rule_id)];
    let mut idx = 2u32;

    if let Some(ref v) = payload.metric_key {
        set_clauses.push(format!("metric_key = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = payload.dimension_filter_json {
        set_clauses.push(format!("dimension_filter_json = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(ref v) = payload.comparator {
        set_clauses.push(format!("comparator = ${idx}"));
        params.push(Box::new(v.clone()));
        idx += 1;
    }
    if let Some(v) = payload.warn_enabled {
        set_clauses.push(format!("warn_enabled = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    if let Some(v) = payload.warn_threshold {
        set_clauses.push(format!("warn_threshold = (${idx}::TEXT)::NUMERIC"));
        params.push(Box::new(v.to_string()));
        idx += 1;
    }
    if let Some(v) = payload.crit_enabled {
        set_clauses.push(format!("crit_enabled = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    if let Some(v) = payload.crit_threshold {
        set_clauses.push(format!("crit_threshold = (${idx}::TEXT)::NUMERIC"));
        params.push(Box::new(v.to_string()));
        idx += 1;
    }
    if let Some(v) = payload.cooldown_seconds {
        set_clauses.push(format!("cooldown_seconds = ${idx}"));
        params.push(Box::new(v));
        idx += 1;
    }
    // Absent keeps the column; an explicit null (or a blank channelsJson) writes NULL
    // (VEZHA-119); a value is bound.
    match channels_json_change(payload.channels_json.clone()) {
        Some(Some(v)) => {
            set_clauses.push(format!("channels_json = ${idx}"));
            params.push(Box::new(v));
            idx += 1;
        }
        Some(None) => set_clauses.push("channels_json = NULL".to_string()),
        None => {}
    }
    match group_change {
        // The group the rule already stores is re-sent by the edit form. It is not written
        // again: `group_id = group_id` keeps whatever the row holds when the statement runs, so
        // a group delete that detached the rule meanwhile is not undone (VEZHA-33 D1 QA, finding 1).
        Some(Some(gid)) if existing_rule.group_id == Some(gid) => {
            set_clauses.push("group_id = group_id".to_string());
        }
        Some(Some(gid)) => {
            set_clauses.push(format!("group_id = ${idx}"));
            params.push(Box::new(gid));
            idx += 1;
        }
        Some(None) => set_clauses.push("group_id = NULL".to_string()),
        None => {}
    }
    match target_change {
        Some(Some(target)) => {
            set_clauses.push(format!("target_user_id = ${idx}"));
            params.push(Box::new(target));
            idx += 1;
        }
        Some(None) => set_clauses.push("target_user_id = NULL".to_string()),
        None => {}
    }
    let wrote = !set_clauses.is_empty();
    // The row the answer is built from. When the request writes, it is read back INSIDE the
    // transaction of the UPDATE (VEZHA-33 wave A follow-up): a cluster delete that waited for
    // the commit can cascade the rule away before a read after the commit, and the committed
    // update would answer 500 "failed to load updated alert rule". The row lock of the UPDATE
    // holds that delete off until the commit, so the read sees the row the update wrote.
    let updated_row = if wrote {
        // VEZHA-106: the update and its audit row are one statement (`alert_rule_update_sql`)
        params.push(Box::new(auth.user_id));
        params.push(Box::new(extract_client_ip(&headers)));
        let sql = alert_rule_update_sql(&set_clauses.join(", "), idx, idx + 1);
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as _).collect();
        // VEZHA-33 D1 QA fix (finding 1): a NEW group is locked (FOR KEY SHARE) in the transaction
        // of the UPDATE, as the create does (`lock_alert_rule_group`).
        let tx = _pool_guard
            .begin()
            .await
            .map_err(|err| db_error("failed to begin the alert rule update", err))?;
        if let Some(group_id) = group_to_check {
            // VEZHA-33 D1 TL-notes (finding 1): cluster first, then group (the order of a cluster delete)
            if !lock_alert_rule_cluster(&tx, existing_rule.cluster_id).await? {
                let _ = tx.rollback().await;
                return Err(ApiError::not_found(0x00050001, "cluster not found"));
            }
            if !lock_alert_rule_group(&tx, group_id, existing_rule.cluster_id).await? {
                let _ = tx.rollback().await;
                return Err(alert_rule_group_refusal());
            }
        }
        tx.execute(&sql, &param_refs)
            .await
            .map_err(|err| db_error("failed to update alert rule", err))?;
        let row = load_updated_alert_rule_row(&*tx, rule_id).await?;
        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit the alert rule update", err))?;
        row
    } else {
        load_updated_alert_rule_row(&*_pool_guard, rule_id).await?
    };
    let updated_rule = alert_rule_from_row(&updated_row);

    // VEZHA-33 D1 QA fix (finding 2): the connection is given back BEFORE the NATS publish. An edit, a disable or an enable is
    // seen by the evaluator of this node at once (VEZHA-114); the cluster is the one the STORED
    // rule belongs to.
    drop(_pool_guard);
    if wrote {
        alert_eval::announce_rules_changed(state.nats().as_ref(), existing_rule.cluster_id).await;
    }

    Ok(Json(alert_rule_to_response(&updated_rule)))
}

pub(crate) async fn delete_alert_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, rule_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let rule_id = parse_uuid(&rule_id)?;

    // The rule's creator and cluster are read on a connection that goes back BEFORE the ownership gate (VEZHA-35 PG2c-2, PG2c-1b QA
    // F-1: no connection of the in-tree pool is held while the gate waits for the directory pool); the delete takes one after it.
    let (owner_id, rule_cluster): (Uuid, Uuid) = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        let owner_row = read_client
            .query_opt(
                "SELECT user_id, cluster_id FROM alert_rules WHERE id = $1",
                &[&rule_id],
            )
            .await
            .map_err(|err| db_error("failed to load alert rule owner", err))?
            .ok_or_else(|| ApiError::not_found(0x00050009, "alert rule not found"))?;
        (owner_row.get("user_id"), owner_row.get("cluster_id"))
    };
    // VEZHA-121: a rule of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, rule_cluster, || {
        ApiError::not_found(0x00050009, "alert rule not found")
    })?;

    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(&state, rule_cluster, owner_id, &auth, || {
        ApiError::forbidden(0x0005000A, "alert rule delete denied")
    })
    .await?;

    // VEZHA-106: the delete and its audit row are one statement
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    client
        .execute(
            DELETE_ALERT_RULE_SQL,
            &[&rule_id, &auth.user_id, &extract_client_ip(&headers)],
        )
        .await
        .map_err(|err| db_error("failed to delete alert rule", err))?;
    // the evaluator of this node stops using the rule at once (VEZHA-114)
    // (VEZHA-33 S1, step (f): the connection is given back before the NATS publish)
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), rule_cluster).await;

    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn list_alert_rules_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<AlertRuleResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the access gate first, both on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let owner_id =
        cluster_owner_for_route(&state, cluster_id, "failed to load cluster for alert rules")
            .await?
            .ok_or_else(|| ApiError::not_found(0x0005000D, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0005000E, "cluster access denied"));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT * FROM alert_rules WHERE cluster_id = $1 ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|err| db_error("failed to list cluster alert rules", err))?;

    let rules = rows
        .iter()
        .map(alert_rule_from_row)
        .map(|rule| alert_rule_to_response(&rule))
        .collect();
    Ok(Json(rules))
}

pub(crate) async fn list_incidents_by_cluster(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Query(query): Query<IncidentListQuery>,
) -> Result<Json<IncidentListResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let window = pagination::page_window(
        query.page,
        query.page_size,
        20,
        pagination::INCIDENT_MAX_PAGE_SIZE,
    );
    let (page, page_size, offset) = (window.page, window.page_size, window.offset);

    // the cluster's maker and the role gate first, both on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    let owner_id =
        cluster_owner_for_route(&state, cluster_id, "failed to load cluster for incidents")
            .await?
            .ok_or_else(|| ApiError::not_found(0x00040001, "cluster not found"))?;

    let role = get_member_role_db(&state, cluster_id, owner_id, &auth)
        .await?
        .ok_or_else(|| ApiError::forbidden(0x00040002, "cluster access denied"))?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    // Role-based filtering (VEZHA-123: ONE predicate, shared with the by-id reads):
    // Viewer: only global incidents
    // Manager: global + incidents of the rules (or rule groups) that target them (VEZHA-122)
    // Admin/Owner: all
    let visibility =
        vezha_domain::access::IncidentVisibility::for_role(role.as_str(), auth.user_id);
    let filter = incident_visibility::IncidentVisibilitySql::condition(&visibility, 2);
    let bound_user = visibility.bound_user();
    let mut filter_params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&cluster_id];
    if let Some(ref user_id) = bound_user {
        filter_params.push(user_id);
    }
    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT AS total FROM incidents \
         WHERE cluster_id = $1 AND {filter}"
    );
    let t = client
        .query_one(count_sql.as_str(), &filter_params)
        .await
        .map_err(|err| db_error("count incidents", err))?;
    let total = t.get::<_, i64>("total");
    let list_sql = format!(
        "{INCIDENT_WITH_SERVER_NAME_SQL} WHERE cluster_id = $1 AND {filter} \
         ORDER BY created_at DESC LIMIT ${} OFFSET ${}",
        filter_params.len() + 1,
        filter_params.len() + 2
    );
    let mut list_params = filter_params.clone();
    list_params.push(&page_size);
    list_params.push(&offset);
    let rows = client
        .query(list_sql.as_str(), &list_params)
        .await
        .map_err(|err| db_error("list incidents", err))?;

    // VEZHA-120: the server name comes with the row (`INCIDENT_WITH_SERVER_NAME_SQL`), as on
    // the by-id read and the acknowledge answer
    let items: Vec<IncidentResponse> = rows.iter().map(incident_response_from_row).collect();

    Ok(Json(IncidentListResponse {
        total,
        page,
        page_size,
        items,
    }))
}

pub(crate) async fn get_incident(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<IncidentResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    // The incident is read on a connection that goes back BEFORE the gates (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait for the directory pool); the visibility check takes one after them.
    let incident_row = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt(
                format!("{INCIDENT_WITH_SERVER_NAME_SQL} WHERE id = $1").as_str(),
                &[&incident_id],
            )
            .await
            .map_err(|err| db_error("failed to load incident", err))?
    };
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x00040005));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x00040005)
    })?;

    let owner_id = cluster_owner_for_route(
        &state,
        incident.cluster_id,
        "failed to load incident cluster",
    )
    .await?
    .ok_or_else(|| ApiError::not_found(0x00040006, "incident cluster not found"))?;

    let has_access = has_cluster_access_db(&state, incident.cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00040007, "incident access denied"));
    }
    let role = get_member_role_db(&state, incident.cluster_id, owner_id, &auth).await?;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client, &incident, role, &auth, 0x00040005, 0x00040007,
    )
    .await?;

    Ok(Json(incident_response_from_row(&incident_row)))
}

pub(crate) async fn get_incident_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<IncidentEventResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    // The incident is read on a connection that goes back BEFORE the gates (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait for the directory pool); the visibility check and the events take one after them.
    let incident_row = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt("SELECT * FROM incidents WHERE id = $1", &[&incident_id])
            .await
            .map_err(|err| db_error("failed to load incident for events", err))?
    };
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x0004000B));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x0004000B)
    })?;

    let owner_id = cluster_owner_for_route(
        &state,
        incident.cluster_id,
        "failed to load incident cluster for events",
    )
    .await?
    .ok_or_else(|| ApiError::not_found(0x0004000C, "incident cluster not found"))?;

    let has_access = has_cluster_access_db(&state, incident.cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x0004000D, "incident access denied"));
    }
    let role = get_member_role_db(&state, incident.cluster_id, owner_id, &auth).await?;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client, &incident, role, &auth, 0x0004000B, 0x0004000D,
    )
    .await?;

    let event_rows = client
        .query(
            "SELECT id, event_type, message, created_at FROM incident_events \
             WHERE incident_id = $1 ORDER BY created_at ASC",
            &[&incident_id],
        )
        .await
        .map_err(|err| db_error("failed to list incident events", err))?;

    let events: Vec<IncidentEventResponse> = event_rows
        .iter()
        .map(|row| IncidentEventResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            event_type: row.get("event_type"),
            message: row.get("message"),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();

    Ok(Json(events))
}

pub(crate) async fn get_incident_metric_snapshots(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<IncidentMetricSnapshotResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let incident_id = parse_uuid(&incident_id)?;

    // The incident is read on a connection that goes back BEFORE the gates (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait for the directory pool); the visibility check and the rest take one after them.
    let incident_row = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt("SELECT * FROM incidents WHERE id = $1", &[&incident_id])
            .await
            .map_err(|e| db_error("load incident for metrics", e))?
    };
    let Some(incident_row) = incident_row else {
        return Err(incident_visibility::incident_not_found(0x00040012));
    };
    let incident = incident_from_row(&incident_row);
    // VEZHA-121: an incident of another cluster is an unknown id of this one
    require_object_in_path_cluster(&cluster_id, incident.cluster_id, || {
        incident_visibility::incident_not_found(0x00040012)
    })?;

    let owner_id = cluster_owner_for_route(&state, incident.cluster_id, "load cluster for metrics")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00040013, "cluster not found"))?;

    let has_access = has_cluster_access_db(&state, incident.cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00040014, "incident access denied"));
    }
    let role = get_member_role_db(&state, incident.cluster_id, owner_id, &auth).await?;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    // VEZHA-123: what the list hides from this caller does not exist for them either
    incident_visibility::ensure_incident_visible(
        client, &incident, role, &auth, 0x00040012, 0x00040014,
    )
    .await?;

    // Determine cooldown from the alert rule that triggered this incident
    let cooldown_seconds: i64 = {
        let mut cd = 300i64; // default 5 minutes
        if let Some(ref meta_str) = incident.metadata_json {
            if let Ok(meta) = serde_json::from_str::<serde_json::Value>(meta_str) {
                if let Some(rule_id_str) = meta.get("rule_id").and_then(|v| v.as_str()) {
                    if let Ok(rule_uuid) = rule_id_str.parse::<Uuid>() {
                        if let Ok(Some(rule_row)) = client
                            .query_opt(
                                "SELECT cooldown_seconds FROM alert_rules WHERE id = $1",
                                &[&rule_uuid],
                            )
                            .await
                        {
                            cd = rule_row.get::<_, i32>("cooldown_seconds") as i64;
                        }
                    }
                }
            }
        }
        cd.max(60)
    };

    let half_cooldown_seconds = cooldown_seconds / 2;
    let range_from = incident
        .started_at
        .map(|t| datetime::minus_seconds(t, half_cooldown_seconds))
        .unwrap_or_else(|| datetime::minus_seconds(incident.created_at, half_cooldown_seconds));
    let range_to = incident
        .ended_at
        .map(|t| datetime::plus_seconds(t, half_cooldown_seconds))
        .unwrap_or_else(datetime::now);

    // VEZHA-33 (T-ALERT): the business connection is given back BEFORE the metrics pool is asked
    // for one (a pool of four, shared with the ingest): a handler that held a business connection
    // while it waited for a metrics one could starve both pools. The fallback below takes a
    // business connection again, only when it is needed.
    drop(_pool_guard);

    // Try querying metrics_db for the expanded time range
    let server_id_str = incident.server_id.map(|id| id.to_string());
    let mut snapshots: Vec<IncidentMetricSnapshotResponse> = Vec::new();

    // Extract the metric_key from metadata for filtering
    let metric_key: Option<String> = incident
        .metadata_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|meta| {
            meta.get("metric_key")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    if let (Some(met_pool), Some(sid), Some(mk)) = (&state.metrics_db, &server_id_str, &metric_key)
    {
        if let Ok(met_client) = met_pool.get().await {
            let rows = met_client
                .query(
                    "SELECT metric_key, labels_json, metric_value, recorded_at \
                     FROM metric_samples \
                     WHERE server_id = $1 AND metric_key = $2 \
                       AND recorded_at >= $3 AND recorded_at <= $4 \
                     ORDER BY recorded_at ASC",
                    &[sid, mk, &range_from, &range_to],
                )
                .await;
            if let Ok(rows) = rows {
                snapshots = rows
                    .iter()
                    .map(|row| IncidentMetricSnapshotResponse {
                        metric_key: row.get("metric_key"),
                        labels_json: row.get("labels_json"),
                        metric_value: row.get("metric_value"),
                        recorded_at: to_rfc3339(row.get("recorded_at")),
                    })
                    .collect();
            }
        }
    }

    // Fallback to incident_metric_snapshots if metrics_db query returned nothing
    if snapshots.is_empty() {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &_pool_guard;
        let rows = client
            .query(
                "SELECT metric_key, labels_json, metric_value, \
                 recorded_at FROM incident_metric_snapshots \
                 WHERE incident_id = $1 ORDER BY recorded_at ASC",
                &[&incident_id],
            )
            .await
            .map_err(|e| db_error("list metric snapshots", e))?;

        snapshots = rows
            .iter()
            .map(|row| IncidentMetricSnapshotResponse {
                metric_key: row.get("metric_key"),
                labels_json: row.get("labels_json"),
                metric_value: row.get("metric_value"),
                recorded_at: to_rfc3339(row.get("recorded_at")),
            })
            .collect();
    }

    Ok(Json(snapshots))
}

/// The statement of `acknowledge_incident` (VEZHA-124). Parameters: `$1` incident, `$2` its
/// cluster, `$3` the acknowledging user, `$4` the trusted client address of the audit row (or
/// NULL).
///
/// ONE statement, so the acknowledgement and what records it are one atomic unit without a
/// transaction (the pool's single connection is shared by every task, a `BEGIN` on it would
/// capture their statements; the precedents are `ISSUE_LICENSE_SQL` and `redeem_join_otp_sql`):
///
/// * `acked` is the guarded UPDATE: it changes the row only while `acknowledged_at IS NULL`, so
///   a second acknowledge (sequential, or a parallel session that waited on the row lock and
///   re-checks the guard after the first commit) changes nothing and the first acknowledger and
///   time stay.
/// * `event` (the incident event of the kind `Acknowledged`, the evaluator's naming:
///   `AlertTriggered`, `GroupAlertTriggered`, `AutoResolved`; the message names the user, as the
///   incident's own `acknowledgedBy` does) and `audit` (the `AcknowledgeIncident` row the route
///   always wrote) read FROM `acked`, so they are written if and only if the UPDATE changed a
///   row: exactly once per incident, whatever the number of calls or sessions.
///
/// It returns one row, `changed` (1 for the call that acknowledged, 0 for every other). The
/// answer of the route is the incident re-read by a following statement (a statement does not
/// see its own writes, and a call that lost a race must see the winner's).
pub(crate) const ACKNOWLEDGE_INCIDENT_SQL: &str = "\
WITH acked AS ( \
  UPDATE incidents SET acknowledged_at = NOW(), acknowledged_by = $3::uuid \
  WHERE id = $1::uuid AND cluster_id = $2::uuid AND acknowledged_at IS NULL \
  RETURNING id \
), event AS ( \
  INSERT INTO incident_events (id, incident_id, event_type, message) \
  SELECT gen_random_uuid(), acked.id, 'Acknowledged', 'Acknowledged by ' || $3::uuid::text \
  FROM acked \
  RETURNING id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), $2::uuid, $3::uuid, 'AcknowledgeIncident', 'Incident', acked.id, \
         NULL, $4::text \
  FROM acked \
  RETURNING id \
) \
SELECT count(*)::bigint AS changed FROM acked";

pub(crate) async fn acknowledge_incident(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, incident_id)): AxumPath<(String, String)>,
) -> Result<Json<IncidentResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let incident_id = parse_uuid(&incident_id)?;

    // the cluster's maker and the role gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00040016, "cluster not found"))?;

    let role = get_member_role_db(&state, cluster_id, owner_id, &auth)
        .await?
        .ok_or_else(|| ApiError::forbidden(0x00040017, "cluster access denied"))?;

    // Load the incident, on a connection that goes back before the next gate read
    let incident_row = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt(
                "SELECT * FROM incidents WHERE id = $1 AND cluster_id = $2",
                &[&incident_id, &cluster_id],
            )
            .await
            .map_err(|err| db_error("failed to load incident", err))?
    };
    let Some(incident_row) = incident_row else {
        return Err(ApiError::not_found(0x00040018, "incident not found"));
    };
    let incident = incident_from_row(&incident_row);

    // Check acknowledge permissions:
    // Admin can acknowledge any incident
    // Manager can only acknowledge incidents that are not global
    // (i.e. their own server incidents based on target_user_id rules)
    // Viewer cannot acknowledge
    match role.as_str() {
        "Viewer" => {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Manager",
                "Viewer",
                0x00040019,
                "viewers cannot acknowledge incidents",
            ));
        }
        "Manager" if incident.is_global => {
            return Err(refuse_role(
                &auth,
                GateResource::Cluster(cluster_id),
                "Admin",
                "Manager",
                0x0004001A,
                "managers cannot acknowledge global incidents",
            ));
        }
        _ => {}
    }

    // VEZHA-124: what the list hides from this caller does not exist for them either (the
    // role gates above answer first, as on the by-id reads)
    let visibility_role = get_member_role_db(&state, incident.cluster_id, owner_id, &auth).await?;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    incident_visibility::ensure_incident_visible(
        client,
        &incident,
        visibility_role,
        &auth,
        0x00040018,
        0x00040017,
    )
    .await?;

    // VEZHA-124: the acknowledgement, its incident event and its audit row are ONE statement
    // that writes the event and the row only if it changed the incident: a second acknowledge
    // (or a parallel one) changes and records nothing
    let ip = extract_client_ip(&headers);
    client
        .query_one(
            ACKNOWLEDGE_INCIDENT_SQL,
            &[&incident_id, &cluster_id, &auth.user_id, &ip],
        )
        .await
        .map_err(|err| db_error("failed to acknowledge incident", err))?;

    // Re-read the incident (the statement does not see its own writes; a call that lost a race
    // reads the winner's acknowledgement)
    let updated_row = client
        .query_one(
            format!("{INCIDENT_WITH_SERVER_NAME_SQL} WHERE id = $1").as_str(),
            &[&incident_id],
        )
        .await
        .map_err(|err| db_error("failed to reload incident", err))?;

    // VEZHA-120: the same server name as the list and the by-id read (one select)
    Ok(Json(incident_response_from_row(&updated_row)))
}

// ── TASK-029-D: Alert rule groups CRUD ──────────────────────────

/// The rules of one group as every answer that carries a group nests them (VEZHA-118): the
/// list, the single GET, and the POST / PUT write responses all read them here, so they cannot
/// drift apart. Same DTO as the rule list (`AlertRuleResponse`), oldest rule first, and every
/// rule of the group: neither GET nor a write filters the nested rules by caller (access to the
/// cluster, decided before this is called, is the only gate).
///
/// A write response reads them with this statement AFTER the write, on the connection the
/// handler already holds. The pool shares ONE connection and no handler runs a transaction
/// (another request's statements may interleave on that connection), so one statement cannot
/// carry both the write and the read as a unit; the write has completed before this statement
/// is sent on the same connection, so it never sees a state older than the write.
pub(crate) async fn load_alert_rule_group_rules(
    client: &tokio_postgres::Client,
    group_id: Uuid,
) -> Result<Vec<AlertRuleResponse>, ApiError> {
    let rule_rows = client
        .query(
            "SELECT id, user_id, cluster_id, metric_key, dimension_filter_json, \
                    comparator, warn_enabled, warn_threshold, crit_enabled, \
                    crit_threshold, cooldown_seconds, channels_json, \
                    target_user_id, group_id, created_at \
             FROM alert_rules WHERE group_id = $1 ORDER BY created_at ASC",
            &[&group_id],
        )
        .await
        .map_err(|e| db_error("failed to list group rules", e))?;
    Ok(rule_rows
        .iter()
        .map(alert_rule_from_row)
        .map(|r| alert_rule_to_response(&r))
        .collect())
}

pub(crate) async fn list_alert_rule_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<AlertRuleGroupResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    // the cluster's maker and the access gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while they wait)
    let owner_id = cluster_owner_for_route(&state, cluster_id, "failed to load cluster")
        .await?
        .ok_or_else(|| ApiError::not_found(0x00050011, "cluster not found"))?;
    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00050012, "cluster access denied"));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, user_id, cluster_id, name, cooldown_seconds, \
                    channels_json, created_at \
             FROM alert_rule_groups WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list alert rule groups", e))?;

    let mut groups = Vec::new();
    for row in &rows {
        let group_id: Uuid = row.get("id");
        let rules = load_alert_rule_group_rules(client, group_id).await?;

        groups.push(AlertRuleGroupResponse {
            id: group_id.to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            name: row.get("name"),
            cooldown_seconds: row.get("cooldown_seconds"),
            channels_json: row.try_get("channels_json").ok().flatten(),
            created_at: to_rfc3339(row.get("created_at")),
            rules,
        });
    }
    Ok(Json(groups))
}

pub(crate) async fn get_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
) -> Result<Json<AlertRuleGroupResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    // The group is read on a connection that goes back BEFORE the access gate (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the
    // in-tree pool is held while the gate waits for the directory pool); the nested rules take one after it.
    let row = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt(
                "SELECT g.id, g.user_id, g.cluster_id, g.name, g.cooldown_seconds, \
                        g.channels_json, g.created_at, c.owner_id \
                 FROM alert_rule_groups g \
                 JOIN clusters c ON c.id = g.cluster_id \
                 WHERE g.id = $1",
                &[&group_id],
            )
            .await
            .map_err(|e| db_error("failed to load group", e))?
            .ok_or_else(|| ApiError::not_found(0x00050014, "group not found"))?
    };

    let owner_id: Uuid = row.get("owner_id");
    let cluster_id: Uuid = row.get("cluster_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, cluster_id, || {
        ApiError::not_found(0x00050014, "group not found")
    })?;
    let has_access = has_cluster_access_db(&state, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x00050015, "cluster access denied"));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rules = load_alert_rule_group_rules(client, group_id).await?;

    Ok(Json(AlertRuleGroupResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        user_id: row.get::<_, Uuid>("user_id").to_string(),
        cluster_id: cluster_id.to_string(),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
        created_at: to_rfc3339(row.get("created_at")),
        rules,
    }))
}

pub(crate) async fn create_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateAlertRuleGroupRequest>,
) -> Result<(StatusCode, Json<AlertRuleGroupResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let cooldown = payload.cooldown_seconds.unwrap_or(300);

    // the cluster and the gate first, on the directory pool (VEZHA-35 PG2c-2, PG2c-1b QA F-1: no connection of the in-tree pool is
    // held while they wait)
    if cluster_owner_for_route(&state, cluster_id, "failed to load cluster")
        .await?
        .is_none()
    {
        return Err(ApiError::not_found(0x00050017, "cluster not found"));
    }
    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(&state, cluster_id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x00050018,
            "cluster access denied",
        ));
    }
    // AUDIT-3: after the gate (an outsider learns nothing from the answer), before anything is written
    // AUDIT-4: a name Postgres cannot store is the same 400 here and not the 500 of the insert
    if group_name_unstorable(&payload.name) {
        return Err(alert_group_name_unstorable_refusal());
    }
    if group_name_too_long(&payload.name) {
        return Err(alert_group_name_refusal());
    }

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    let id = Uuid::new_v4();
    // VEZHA-106: the insert and its audit row are one statement. The group is read back INSIDE
    // the transaction of the insert (VEZHA-33 wave A follow-up): a cluster delete that waited
    // for the insert (its foreign key holds the cluster row) can cascade the new group away
    // before a read after the commit, and the committed create would answer 500 "failed to load
    // created group".
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the group create", e))?;
    tx.execute(
        CREATE_ALERT_RULE_GROUP_SQL,
        &[
            &id,
            &auth.user_id,
            &cluster_id,
            &payload.name,
            &cooldown,
            &payload.channels_json,
            &extract_client_ip(&headers),
        ],
    )
    .await
    .map_err(|e| db_error("failed to create group", e))?;
    let row = tx
        .query_one(
            "SELECT id, user_id, cluster_id, name, cooldown_seconds, \
                    channels_json, created_at \
             FROM alert_rule_groups WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load created group", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the group create", e))?;
    let client: &tokio_postgres::Client = &_pool_guard;
    // a new group answers what GET would: its rules, none of which exist yet (VEZHA-118)
    let rules = load_alert_rule_group_rules(client, id).await?;
    // VEZHA-33 D1 QA fix (finding 2): the read-backs are done, the connection goes back to the
    // pool BEFORE the NATS publish (up to 2 s when the client's queue is full).
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), cluster_id).await;

    Ok((
        StatusCode::CREATED,
        Json(AlertRuleGroupResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            name: row.get("name"),
            cooldown_seconds: row.get("cooldown_seconds"),
            channels_json: row.try_get("channels_json").ok().flatten(),
            created_at: to_rfc3339(row.get("created_at")),
            rules,
        }),
    ))
}

pub(crate) async fn update_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
    Json(payload): Json<UpdateAlertRuleGroupRequest>,
) -> Result<Json<AlertRuleGroupResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    // The group's creator and cluster are read on a connection that goes back BEFORE the ownership gate (VEZHA-35 PG2c-2, PG2c-1b QA
    // F-1: no connection of the in-tree pool is held while the gate waits for the directory pool); the update takes one after it.
    let meta = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        // The sent name is NOT a parameter of this statement (AUDIT-4, QA finding N1 of AUDIT-3): a comparison in SQL with a name Postgres cannot
        // store (a NUL) failed the statement and answered 500 before the role gate and the 404. The stored name is read and compared in Rust,
        // after both (below).
        read_client
            .query_opt(
                "SELECT g.user_id, g.cluster_id, g.name AS stored_name \
                 FROM alert_rule_groups g WHERE g.id = $1",
                &[&group_id],
            )
            .await
            .map_err(|e| db_error("failed to load group", e))?
            .ok_or_else(|| ApiError::not_found(0x0005001A, "group not found"))?
    };

    let group_user_id: Uuid = meta.get("user_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, meta.get::<_, Uuid>("cluster_id"), || {
        ApiError::not_found(0x0005001A, "group not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites. VEZHA-121: the creator
    // of a group who has left its cluster no longer updates it (VEZHA-118 let them, and
    // answered `rules: []` so that they could not read the nested rules); a caller without
    // access is refused before anything is written.
    require_may_modify_cluster_object_db(
        &state,
        meta.get::<_, Uuid>("cluster_id"),
        group_user_id,
        &auth,
        || ApiError::forbidden(codes::ERR_GROUP_UPDATE_DENIED, "group update denied"),
    )
    .await?;
    // AUDIT-3: a rename past the bound is refused. A group whose stored name is already longer stays usable: it can be updated without a
    // `name`, with its own name sent back unchanged (what the form of the UI does), or renamed to a short one.
    // AUDIT-4: a name Postgres cannot store is the 400 of the bound, here, after the gate and the 404 (never a 500 from the update)
    if payload.name.as_deref().is_some_and(group_name_unstorable) {
        return Err(alert_group_name_unstorable_refusal());
    }
    // `name_unchanged`: the request carries the very name the group has (a client that sends the whole form back); compared in Rust
    let name_unchanged = payload.name.as_deref() == Some(meta.get::<_, &str>("stored_name"));
    if payload.name.as_deref().is_some_and(group_name_too_long) && !name_unchanged {
        return Err(alert_group_name_refusal());
    }

    // `name` and `cooldownSeconds` are NOT NULL, so a `null` there keeps (as absent does);
    // `channelsJson` is nullable: absent keeps, `null` or a blank text clears (VEZHA-119).
    let (set_channels, channels_json) = match channels_json_change(payload.channels_json) {
        Some(value) => (true, value),
        None => (false, None),
    };
    // VEZHA-106: the update and its audit row are one statement
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_one(
            UPDATE_ALERT_RULE_GROUP_SQL,
            &[
                &group_id,
                &payload.name,
                &payload.cooldown_seconds,
                &set_channels,
                &channels_json,
                &auth.user_id,
                &extract_client_ip(&headers),
            ],
        )
        .await
        .map_err(|e| db_error("failed to update group", e))?;
    // the answer nests the group's rules exactly as GET does (VEZHA-118)
    let rules = load_alert_rule_group_rules(client, group_id).await?;
    // VEZHA-33 D1 QA fix (finding 2): the read-back is done, the connection goes back to the
    // pool BEFORE the NATS publish (up to 2 s when the client's queue is full).
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), row.get::<_, Uuid>("cluster_id"))
        .await;

    Ok(Json(AlertRuleGroupResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        user_id: row.get::<_, Uuid>("user_id").to_string(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
        created_at: to_rfc3339(row.get("created_at")),
        rules,
    }))
}

pub(crate) async fn delete_alert_rule_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, group_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let group_id = parse_uuid(&group_id)?;

    // The group's creator and cluster are read on a connection that goes back BEFORE the ownership gate (VEZHA-35 PG2c-2, PG2c-1b QA
    // F-1: no connection of the in-tree pool is held while the gate waits for the directory pool); the delete takes one after it.
    let meta = {
        let pool = &state.business_db;
        let read_guard = pool.get().await?;
        let read_client = &*read_guard;
        read_client
            .query_opt(
                "SELECT g.user_id, g.cluster_id FROM alert_rule_groups g WHERE g.id = $1",
                &[&group_id],
            )
            .await
            .map_err(|e| db_error("failed to load group", e))?
            .ok_or_else(|| ApiError::not_found(0x0005001D, "group not found"))?
    };

    let group_user_id: Uuid = meta.get("user_id");
    let group_cluster: Uuid = meta.get("cluster_id");
    // VEZHA-121: a group of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, group_cluster, || {
        ApiError::not_found(0x0005001D, "group not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(&state, group_cluster, group_user_id, &auth, || {
        ApiError::forbidden(codes::ERR_GROUP_DELETE_DENIED, "group delete denied")
    })
    .await?;

    let pool = &state.business_db;
    let mut _pool_guard = pool.get().await?;
    // VEZHA-33 D1 (owner-approved change of a pin): the detach of the group's rules and the
    // audited delete of the group are ONE transaction. Before, the rules stayed detached when the
    // audited delete failed (VEZHA-106 pinned that); now a failed delete leaves the group and its
    // rules exactly as they were. The evaluator is told AFTER the commit (the connection is given
    // back first, step (f)); a rolled-back delete changed nothing and announces nothing.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the group delete", e))?;
    // VEZHA-33 integration 4 (D1 TL review finding 1, the one handler left with the opposite
    // order): the CLUSTER row is locked FOR KEY SHARE first, as the rule writes do
    // (`lock_alert_rule_cluster`) and as the cascade of a cluster delete takes its rows: cluster,
    // then group, then rules. The audit insert of the delete below needs a key share on the cluster
    // row at its end; taken after the group lock that was the cycle against a cluster delete
    // (cluster exclusive, then its cascade over the groups). A cluster that is already gone has no
    // row and the answer is ignored: its groups went with it, the statements below then change
    // nothing and the answer stays the 204 it was.
    tx.query_opt(
        "SELECT 1 FROM clusters WHERE id = $1 FOR KEY SHARE",
        &[&group_cluster],
    )
    .await
    .map_err(|e| db_error("failed to lock the cluster of the group for its delete", e))?;
    // VEZHA-33 D1 QA fix (finding 1): the group row is locked FOR UPDATE BEFORE the rules are
    // detached. A rule write that holds its FOR KEY SHARE lock (`lock_alert_rule_group`) commits
    // first and this detach sees its row; one that comes later finds the group gone and is
    // refused. (A group already deleted by another request has no row: the statements below then
    // change nothing, as before.)
    tx.query_opt(
        "SELECT id FROM alert_rule_groups WHERE id = $1 FOR UPDATE",
        &[&group_id],
    )
    .await
    .map_err(|e| db_error("failed to lock the group for its delete", e))?;
    tx.execute(
        "UPDATE alert_rules SET group_id = NULL WHERE group_id = $1",
        &[&group_id],
    )
    .await
    .map_err(|e| db_error("failed to detach rules from group", e))?;
    // VEZHA-106: the delete and its audit row are one statement
    tx.execute(
        DELETE_ALERT_RULE_GROUP_SQL,
        &[&group_id, &auth.user_id, &extract_client_ip(&headers)],
    )
    .await
    .map_err(|e| db_error("failed to delete group", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the group delete", e))?;
    drop(_pool_guard);
    alert_eval::announce_rules_changed(state.nats().as_ref(), group_cluster).await;
    Ok(StatusCode::NO_CONTENT)
}
