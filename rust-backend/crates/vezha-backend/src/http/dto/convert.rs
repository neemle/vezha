use crate::*;
use vezha_domain::entities::{
    AlertRule, Cluster, GeoBlock, GlobalGeoBlock, Incident, NotificationChannel, Server, User,
};

pub(crate) fn user_from_row(row: &tokio_postgres::Row) -> User {
    User {
        id: row.get("id"),
        email: row.get("email"),
        password: row.get("password"),
        name: row.get("name"),
        is_admin: row.get("is_admin"),
        created_at: row.get("created_at"),
        license_level: row.get("license_level"),
        license_expires_at: row.get("license_expires_at"),
        platform_paused: row.get("platform_paused"),
        ip_mismatch_policy: row.get("ip_mismatch_policy"),
        blocked_at: row.try_get("blocked_at").ok().flatten(),
        deleted_at: row.try_get("deleted_at").ok().flatten(),
    }
}

pub(crate) fn cluster_from_row(row: &tokio_postgres::Row) -> Cluster {
    Cluster {
        id: row.get("id"),
        owner_id: row.get("owner_id"),
        name: row.get("name"),
        offline_threshold_seconds: row.get("offline_threshold_seconds"),
        metric_window_config_json: row.try_get("metric_window_config_json").ok().flatten(),
        selected_charts_json: row.try_get("selected_charts_json").ok().flatten(),
        enabled_collectors_json: row.try_get("enabled_collectors_json").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

pub(crate) fn server_from_row(row: &tokio_postgres::Row) -> Server {
    Server {
        id: row.get("id"),
        cluster_id: row.get("cluster_id"),
        name: row.get("name"),
        hostname: row.try_get("hostname").ok().flatten(),
        os: row.try_get("os").ok().flatten(),
        pinned_ip: row.try_get("pinned_ip").ok().flatten(),
        platform_paused: row.try_get("platform_paused").unwrap_or(false),
        ingest_mode: row
            .try_get("ingest_mode")
            .unwrap_or_else(|_| "Active".to_string()),
        alias: row.try_get("alias").ok().flatten(),
        ip_stick_mode: row.try_get("ip_stick_mode").unwrap_or(true),
        created_at: row.get("created_at"),
        agent_version: row.try_get("agent_version").ok().flatten(),
        arch: row.try_get("arch").ok().flatten(),
        last_ip: row.try_get("last_ip").ok().flatten(),
        last_seen_at: row.try_get("last_seen_at").ok().flatten(),
        has_gui: row.try_get("has_gui").ok().flatten(),
    }
}

pub(crate) fn read_int_column(row: &tokio_postgres::Row, col: &str) -> i32 {
    row.try_get::<_, i32>(col)
        .or_else(|_| row.try_get::<_, i64>(col).map(|v| v as i32))
        .unwrap_or(0)
}

pub(crate) fn alert_rule_from_row(row: &tokio_postgres::Row) -> AlertRule {
    let warn_threshold = read_int_column(row, "warn_threshold");
    let crit_threshold = read_int_column(row, "crit_threshold");
    AlertRule {
        id: row.get("id"),
        user_id: row.get("user_id"),
        cluster_id: row.get("cluster_id"),
        metric_key: row.get("metric_key"),
        dimension_filter_json: row.try_get("dimension_filter_json").ok().flatten(),
        comparator: row.get("comparator"),
        warn_enabled: row.get("warn_enabled"),
        warn_threshold,
        crit_enabled: row.get("crit_enabled"),
        crit_threshold,
        cooldown_seconds: row.try_get("cooldown_seconds").unwrap_or(300),
        channels_json: row.try_get("channels_json").ok().flatten(),
        target_user_id: row.try_get("target_user_id").ok().flatten(),
        group_id: row.try_get("group_id").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

pub(crate) fn incident_from_row(row: &tokio_postgres::Row) -> Incident {
    Incident {
        id: row.get("id"),
        cluster_id: row.get("cluster_id"),
        server_id: row.try_get("server_id").ok().flatten(),
        title: row.try_get("title").unwrap_or_default(),
        incident_type: row
            .try_get("type")
            .unwrap_or_else(|_| "MetricAlert".to_string()),
        severity: row
            .try_get("severity")
            .unwrap_or_else(|_| "Warning".to_string()),
        is_global: row.try_get("is_global").unwrap_or(false),
        started_at: row.try_get("started_at").ok().flatten(),
        ended_at: row.try_get("ended_at").ok().flatten(),
        metadata_json: row.try_get("metadata_json").ok().flatten(),
        acknowledged_at: row.try_get("acknowledged_at").ok().flatten(),
        acknowledged_by: row.try_get("acknowledged_by").ok().flatten(),
        created_at: row.get("created_at"),
    }
}

/// The row of the legacy `notification_channels` table as the entity. VEZHA-29 S-RAW-12: nothing of production code reads that row any
/// more (the `PersonalChannels` port does), so this is kept for `entity_paths_tests`, which pins that the row maps onto the domain's entity.
#[cfg(test)]
pub(crate) fn notification_channel_from_row(row: &tokio_postgres::Row) -> NotificationChannel {
    NotificationChannel {
        id: row.get("id"),
        user_id: row.get("user_id"),
        channel_type: row.get("type"),
        config_json: row.get("config_json"),
        display_name: row.try_get("display_name").ok().flatten(),
        verified: row.try_get("verified").unwrap_or(false),
        created_at: row.get("created_at"),
    }
}

pub(crate) fn geo_block_from_row(row: &tokio_postgres::Row) -> GeoBlock {
    GeoBlock {
        id: row.get("id"),
        customer_id: row.get("customer_id"),
        level: row.get("level"),
        code: row.get("code"),
        created_at: row.get("created_at"),
    }
}

/// The licence response of a `licenses` row selected with `license_is_active_today!()`: the
/// `is_active` label is the database's (its `CURRENT_DATE`), not the application's UTC date.
pub(crate) fn license_response_from_row(row: &tokio_postgres::Row) -> LicenseResponse {
    let start_date: Day = row.get("start_date");
    let end_date: Day = row.get("end_date");
    let paused_at: Option<Timestamp> = row.get("paused_at");
    let cancelled_at: Option<Timestamp> = row.get("cancelled_at");
    let deleted_at: Option<Timestamp> = row.get("deleted_at");
    let is_active: bool = row.get("is_active_today");

    LicenseResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        customer_id: row.get::<_, Uuid>("customer_id").to_string(),
        level: row.get("level"),
        start_date: datetime::day_to_string(start_date),
        duration_months: row.get("duration_months"),
        end_date: datetime::day_to_string(end_date),
        paused_at: paused_at.map(to_rfc3339),
        pause_reason: row.get("pause_reason"),
        created_by_user_id: row.get::<_, Uuid>("created_by_user_id").to_string(),
        created_at: to_rfc3339(row.get("created_at")),
        is_active,
        cancelled_at: cancelled_at.map(to_rfc3339),
        cancel_reason: row.get("cancel_reason"),
        cancel_comment: row.get("cancel_comment"),
        deleted_at: deleted_at.map(to_rfc3339),
    }
}

/// The assignment response of a row selected with `assignment_is_pending_today!()`: the
/// `is_pending` label is the database's (its `CURRENT_DATE`), not the application's UTC date.
pub(crate) fn assignment_response_from_row(
    row: &tokio_postgres::Row,
) -> ServerLicenseAssignmentResponse {
    let deactivated_at = row.get::<_, Option<Day>>("deactivated_at");
    ServerLicenseAssignmentResponse {
        id: row.get::<_, Uuid>("id").to_string(),
        server_id: row.get::<_, Uuid>("server_id").to_string(),
        license_id: row.get::<_, Uuid>("license_id").to_string(),
        activates_at: datetime::day_to_string(row.get::<_, Day>("activates_at")),
        deactivated_at: deactivated_at.map(datetime::day_to_string),
        is_pending: row.get("is_pending_today"),
        level: row.get("level"),
        duration_months: row.get("duration_months"),
        end_date: datetime::day_to_string(row.get::<_, Day>("end_date")),
    }
}

pub(crate) fn cluster_to_response(cluster: &Cluster) -> ClusterResponse {
    ClusterResponse {
        id: cluster.id.to_string(),
        owner_id: cluster.owner_id.to_string(),
        name: cluster.name.clone(),
        offline_threshold_seconds: cluster.offline_threshold_seconds,
        selected_charts: deserialize_selected_charts(cluster.selected_charts_json.as_deref()),
        enabled_collectors: cluster
            .enabled_collectors_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok()),
        created_at: to_rfc3339(cluster.created_at),
    }
}

/// The effective license level of a server: `Ok(None)` when no license is active (the server
/// is on the Free level), `Err` when the lookup itself FAILED (VEZHA-214: that is not Free).
/// Decided by the same loader and resolver as the agent handshake (VEZHA-162): a paused, deleted,
/// not-yet-active, expired or unknown-level licence does not count, the highest level wins, and
/// the level is told in its one spelling (`360`, `720`, `Total`), whatever spelling the row
/// stores (`Level720` is `720`: the UI compares the bare form, BUG-002).
pub(crate) async fn try_effective_license_level(
    client: &tokio_postgres::Client,
    server_id: Uuid,
) -> Result<Option<String>, tokio_postgres::Error> {
    let held = grpc_modes::load_licence_of_server(client, server_id).await?;
    Ok(held.licence.map(|l| l.level.canonical().to_string()))
}

/// The level the loaded facts judge (the same judgement, `vezha_domain::policy::decide_licence`, as [`try_effective_license_level`] and the
/// agent's handshake): `None` for no assignment and for every licence that does not count (paused, deleted, cancelled, not yet active,
/// expired, deactivated, of a level nobody knows), the highest level otherwise, in its one spelling.
pub(crate) fn effective_license_level_of(
    facts: Option<&vezha_domain::policy::LicenceFacts>,
) -> Option<String> {
    vezha_domain::policy::decide_licence(facts)
        .licence
        .map(|l| l.level.canonical().to_string())
}

/// [`try_effective_license_level`] through the access port (VEZHA-35 PG2c-2): the facts are read on the directory pool (one checkout,
/// no connection of the in-tree pool held), the judgement is the domain's. A read that FAILS is an `Err`, which the licence gates answer
/// with their 503 (VEZHA-214: a failed lookup is not "Free").
pub(crate) async fn licence_level_through_port(
    state: &AppState,
    server_id: Uuid,
) -> Result<Option<String>, vezha_application::RepoError> {
    let facts = state
        .ports
        .cluster_access
        .server_licences(server_id)
        .await?;
    Ok(effective_license_level_of(facts.as_ref()))
}

pub(crate) fn server_to_response(server: &Server) -> ServerResponse {
    ServerResponse {
        id: server.id.to_string(),
        cluster_id: server.cluster_id.to_string(),
        name: server.name.clone(),
        hostname: server.hostname.clone(),
        os: server.os.clone(),
        pinned_ip: server.pinned_ip.clone(),
        platform_paused: server.platform_paused,
        ingest_mode: server.ingest_mode.clone(),
        alias: server.alias.clone(),
        ip_stick_mode: server.ip_stick_mode,
        created_at: to_rfc3339(server.created_at),
        effective_license_level: None,
        ingest_blocked_reason: None,
        agent_version: server.agent_version.clone(),
        latest_agent_version: LATEST_AGENT_VERSION.to_string(),
        arch: server.arch.clone(),
        last_ip: server.last_ip.clone(),
        web_native_detected: None,
        web_stream_detected: None,
        web_stream_containers: None,
        web_logs_disabled: None,
        has_gui: server.has_gui,
    }
}

/// VEZHA-71: THE server representation of the database path. `GET .../servers/{id}`, `PUT
/// .../servers/{id}` and `PUT .../servers/{id}/pause` answer it, so a client that replaces its
/// state with a write's answer loses nothing the read carries: the row's fields (`lastIp`,
/// `hasGui`, ...), the effective licence level (the one resolver of the agent handshake) and
/// the web-discovery flags of the latest telemetry sample. Must be called WITHOUT the store
/// lock held (the telemetry read takes it).
///
/// VEZHA-33 D2 QA-fix: in TWO steps so that no pooled business connection is held across the
/// Redis read of the telemetry sample. `server_response_db` is the database half (the row's
/// fields and the licence level, with the caller's connection); the caller then gives its
/// connection back (`drop`) and calls `enrich_web_discovery`, whose Redis `GET` is bounded by
/// [`TELEMETRY_REDIS_TIMEOUT`].
pub(crate) async fn server_response_db(
    client: &tokio_postgres::Client,
    server: &Server,
    owner_may_run_agents: Option<bool>,
) -> ServerResponse {
    let mut resp = server_to_response(server);
    apply_licence_state(&mut resp, client, server, owner_may_run_agents).await;
    resp
}

/// Fills the two answers that come from the licence lookup: the displayed level and, since VEZHA-208
/// E-UX1, `ingestBlockedReason` (why the agent of the server is told to ignore its telemetry, so the
/// list can say "licence required - not ingesting" instead of a green "Active" next to an agent that
/// sends nothing). One lookup serves both; a lookup that FAILED leaves the level absent, as before,
/// and claims no missing licence (`ingest_block` is told `None`; since E-UX2 it then answers
/// `licenceUnknown` when no other fact decides, so the page does not draw "ingesting").
///
/// E-UX2 (F-6): the owner's standing comes first. The caller reads it BEFORE it takes its connection of the
/// in-tree pool ([`owner_may_run_agents_via_port`]: the directory pool, as every gate does, VEZHA-35 PG2c-1b
/// QA F-1) and passes it in: `Some(true)` the owner may run agents, `Some(false)` the hello of its agents is
/// refused, `None` not known.
pub(crate) async fn apply_licence_state(
    resp: &mut ServerResponse,
    client: &tokio_postgres::Client,
    server: &Server,
    owner_may_run_agents: Option<bool>,
) {
    let lookup = try_effective_license_level(client, server.id).await.ok();
    resp.ingest_blocked_reason = vezha_domain::policy::ingest_block(
        owner_may_run_agents,
        lookup.as_ref().map(|level| level.is_some()),
        server.platform_paused,
        &server.ingest_mode,
    )
    .map(|block| block.wire());
    resp.effective_license_level = lookup.flatten();
}

/// The owner's standing as the agent side judges it (`OwnerState::may_run_agents`: the hello of a blocked,
/// deleted or paused owner's agent is refused) of a cluster, through the access port (the directory pool, the
/// read every gate uses; it never panics on an odd mark of the account the way `Row::get` does). `None` when
/// the read failed or found no cluster (a failed read claims nothing: VEZHA-214's rule, E-UX2 F-6).
pub(crate) async fn owner_may_run_agents_via_port(
    state: &AppState,
    cluster_id: Uuid,
) -> Option<bool> {
    state
        .ports
        .cluster_access
        .owner(cluster_id)
        .await
        .ok()
        .flatten()
        .map(|owner| owner.state.may_run_agents())
}

/// Populate the web-discovery capability flags on a server response from
/// the most recent telemetry sample. Silently leaves them unset when no
/// sample is available — UI treats absent as "no data yet" vs. `false`
/// (which means "agent reports nothing here").
pub(crate) async fn enrich_web_discovery(
    resp: &mut ServerResponse,
    state: &AppState,
    server_id: Uuid,
) {
    let sample = match get_telemetry_sample(state, server_id).await {
        Some(s) => s,
        None => return,
    };
    if let Some(disc) = sample.web_discovery {
        resp.web_native_detected = Some(disc.native_detected);
        resp.web_stream_detected = Some(disc.streamed_detected);
        resp.web_stream_containers = Some(disc.streamed_containers);
        resp.web_logs_disabled = Some(disc.logs_disabled);
    }
}

pub(crate) fn alert_rule_to_response(rule: &AlertRule) -> AlertRuleResponse {
    AlertRuleResponse {
        id: rule.id.to_string(),
        user_id: rule.user_id.to_string(),
        cluster_id: rule.cluster_id.to_string(),
        metric_key: rule.metric_key.clone(),
        dimension_filter_json: rule.dimension_filter_json.clone(),
        comparator: rule.comparator.clone(),
        warn_enabled: rule.warn_enabled,
        warn_threshold: rule.warn_threshold,
        crit_enabled: rule.crit_enabled,
        crit_threshold: rule.crit_threshold,
        cooldown_seconds: rule.cooldown_seconds,
        channels_json: rule.channels_json.clone(),
        target_user_id: rule.target_user_id.map(|id| id.to_string()),
        group_id: rule.group_id.map(|id| id.to_string()),
        created_at: to_rfc3339(rule.created_at),
    }
}

/// VEZHA-120: THE select of every route that answers the incident object (the list, the by-id
/// read and the acknowledge answer; each appends its own `WHERE`). The `server_name` column is
/// the one name of the incident's server: its alias unless that is empty, else its name, and NULL
/// only when the server row does not exist. It used to be resolved three ways (the list: alias,
/// else hostname, else name, an empty alias kept as ""; the by-id read: alias unless empty, else
/// name; the acknowledge answer: never, `null`). `alert_eval.rs` names the server in its
/// notifications by the same rule. Read it with [`incident_response_from_row`], nothing else.
pub(crate) const INCIDENT_WITH_SERVER_NAME_SQL: &str = "SELECT incidents.*, \
     (SELECT COALESCE(NULLIF(s.alias, ''), s.name) FROM servers s \
      WHERE s.id = incidents.server_id) AS server_name \
     FROM incidents";

/// The incident object of a row of [`INCIDENT_WITH_SERVER_NAME_SQL`]: the one mapping of the
/// server field (`serverId` from the row, `serverName` from its `server_name` column).
pub(crate) fn incident_response_from_row(row: &tokio_postgres::Row) -> IncidentResponse {
    let mut response = incident_to_response(&incident_from_row(row));
    response.server_name = row.get("server_name");
    response
}

pub(crate) fn incident_to_response(incident: &Incident) -> IncidentResponse {
    IncidentResponse {
        id: incident.id.to_string(),
        cluster_id: incident.cluster_id.to_string(),
        server_id: incident.server_id.map(|id| id.to_string()),
        server_name: None,
        incident_type: incident.incident_type.clone(),
        severity: incident.severity.clone(),
        is_global: incident.is_global,
        started_at: incident.started_at.map(to_rfc3339),
        ended_at: incident.ended_at.map(to_rfc3339),
        metadata_json: incident.metadata_json.clone(),
        acknowledged_at: incident.acknowledged_at.map(to_rfc3339),
        acknowledged_by: incident.acknowledged_by.map(|id| id.to_string()),
        created_at: to_rfc3339(incident.created_at),
    }
}

pub(crate) fn notification_channel_to_response(
    channel: &NotificationChannel,
) -> NotificationChannelResponse {
    NotificationChannelResponse {
        id: channel.id.to_string(),
        user_id: channel.user_id.to_string(),
        channel_type: channel.channel_type.clone(),
        config_json: channel.config_json.clone(),
        display_name: channel.display_name.clone(),
        verified: channel.verified,
        created_at: to_rfc3339(channel.created_at),
    }
}

pub(crate) fn geo_block_to_response(block: &GeoBlock) -> GeoBlockResponse {
    GeoBlockResponse {
        id: block.id.to_string(),
        customer_id: block.customer_id.to_string(),
        level: block.level.clone(),
        code: block.code.clone(),
        created_at: to_rfc3339(block.created_at),
    }
}

pub(crate) fn global_geo_block_to_response(b: &GlobalGeoBlock) -> GlobalGeoBlockResponse {
    GlobalGeoBlockResponse {
        id: b.id.to_string(),
        level: b.level.clone(),
        code: b.code.clone(),
        block_type: b.block_type.clone(),
        created_at: to_rfc3339(b.created_at),
    }
}

pub(crate) fn global_geo_block_from_row(row: &tokio_postgres::Row) -> GlobalGeoBlock {
    GlobalGeoBlock {
        id: row.get("id"),
        level: row.get("level"),
        code: row.get("code"),
        block_type: row.get("block_type"),
        created_at: row.get("created_at"),
    }
}

pub(crate) fn admin_user_to_response(user: &User) -> AdminUserResponse {
    AdminUserResponse {
        id: user.id.to_string(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
        license_level: user.license_level.clone(),
        created_at: to_rfc3339(user.created_at),
        platform_paused: user.platform_paused,
        ip_mismatch_policy: user.ip_mismatch_policy.clone(),
        blocked_at: user.blocked_at.map(to_rfc3339),
        deleted_at: user.deleted_at.map(to_rfc3339),
    }
}

pub(crate) fn user_license_to_response(user: &User) -> UserLicenseResponse {
    UserLicenseResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        name: user.name.clone(),
        is_platform_admin: user.is_admin,
        license_level: user.license_level.clone(),
        license_expires_at: user.license_expires_at.map(to_rfc3339),
        platform_paused: user.platform_paused,
        ip_mismatch_policy: user.ip_mismatch_policy.clone(),
        created_at: to_rfc3339(user.created_at),
        is_in_grace_period: false,
        effective_license_level: user.license_level.clone(),
        blocked_at: user.blocked_at.map(to_rfc3339),
    }
}

pub(crate) fn admin_server_summary_to_response(server: &Server) -> AdminServerSummaryResponse {
    AdminServerSummaryResponse {
        id: server.id.to_string(),
        name: server.name.clone(),
        hostname: server.hostname.clone(),
        os: server.os.clone(),
        last_seen_at: server.last_seen_at.map(to_rfc3339),
        active_license_level: None,
        active_license_id: None,
    }
}

pub(crate) fn to_rfc3339(timestamp: Timestamp) -> String {
    datetime::to_rfc3339(timestamp)
}
