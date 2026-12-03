// VEZHA-37: the platform-admin lists (slice H7).

use crate::*;

pub(crate) async fn list_admin_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserLicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, email, password, name, is_admin, created_at, license_level, \
             license_expires_at, platform_paused, ip_mismatch_policy, \
             blocked_at, deleted_at \
             FROM app_users \
             WHERE deleted_at IS NULL \
             ORDER BY created_at ASC",
            &[],
        )
        .await
        .map_err(|err| db_error("failed to list platform-admin users", err))?;

    let users = rows
        .iter()
        .map(user_from_row)
        .map(|user| user_license_to_response(&user))
        .collect();
    Ok(Json(users))
}

pub(crate) async fn list_admin_clusters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminClusterQuery>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let owner_id = query.owner_id.as_deref();

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    list_admin_clusters_db(client, owner_id).await
}

pub(crate) async fn list_admin_clusters_db(
    client: &tokio_postgres::Client,
    owner_id: Option<&str>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let owner_uuid = match owner_id {
        Some(id) => Some(
            Uuid::parse_str(id)
                .map_err(|_| ApiError::bad_request(0x00080001, "invalid ownerId"))?,
        ),
        None => None,
    };

    let cluster_rows = if let Some(uid) = &owner_uuid {
        client
            .query(
                "SELECT c.id, c.owner_id, c.name, \
                 c.offline_threshold_seconds, c.created_at, \
                 c.selected_charts_json, \
                 u.email AS owner_email, \
                 u.name AS customer_name, \
                 (SELECT COUNT(*) FROM servers s \
                  WHERE s.cluster_id = c.id) AS server_count, \
                 (SELECT COUNT(*) FROM licenses l \
                  WHERE l.customer_id = c.owner_id \
                  AND l.is_active = true \
                  AND l.paused_at IS NULL \
                  AND l.cancelled_at IS NULL \
                  AND l.deleted_at IS NULL) \
                  AS active_license_count, \
                 (SELECT COUNT(*) FROM alert_rules ar \
                  WHERE ar.cluster_id = c.id) AS alert_count \
                 FROM clusters c \
                 JOIN app_users u ON u.id = c.owner_id \
                 WHERE c.owner_id = $1 \
                 ORDER BY c.name ASC",
                &[uid],
            )
            .await
    } else {
        client
            .query(
                "SELECT c.id, c.owner_id, c.name, \
                 c.offline_threshold_seconds, c.created_at, \
                 c.selected_charts_json, \
                 u.email AS owner_email, \
                 u.name AS customer_name, \
                 (SELECT COUNT(*) FROM servers s \
                  WHERE s.cluster_id = c.id) AS server_count, \
                 (SELECT COUNT(*) FROM licenses l \
                  WHERE l.customer_id = c.owner_id \
                  AND l.is_active = true \
                  AND l.paused_at IS NULL \
                  AND l.cancelled_at IS NULL \
                  AND l.deleted_at IS NULL) \
                  AS active_license_count, \
                 (SELECT COUNT(*) FROM alert_rules ar \
                  WHERE ar.cluster_id = c.id) AS alert_count \
                 FROM clusters c \
                 JOIN app_users u ON u.id = c.owner_id \
                 ORDER BY c.name ASC",
                &[],
            )
            .await
    }
    .map_err(|e| db_error("failed to list admin clusters", e))?;

    let cluster_ids: Vec<Uuid> = cluster_rows
        .iter()
        .map(|r| r.get::<_, Uuid>("id"))
        .collect();

    let incident_map = load_latest_incidents(client, &cluster_ids).await?;

    let mut clusters = Vec::with_capacity(cluster_rows.len());
    let mut indices = HashMap::with_capacity(cluster_rows.len());
    for row in &cluster_rows {
        let cid: Uuid = row.get("id");
        let charts_json: Option<String> = row.try_get("selected_charts_json").ok().flatten();
        let charts = deserialize_selected_charts(charts_json.as_deref()).unwrap_or_default();

        let (inc_title, inc_started, inc_ended) = match incident_map.get(&cid) {
            Some(inc) => (Some(inc.0.clone()), Some(inc.1.clone()), inc.2.clone()),
            None => (None, None, None),
        };

        let index = clusters.len();
        indices.insert(cid, index);

        clusters.push(AdminClusterDetailResponse {
            id: cid.to_string(),
            name: row.get::<_, String>("name"),
            owner_id: row.get::<_, Uuid>("owner_id").to_string(),
            owner_email: row.get::<_, String>("owner_email"),
            customer_id: row.get::<_, Uuid>("owner_id").to_string(),
            customer_name: row.get::<_, String>("customer_name"),
            created_at: to_rfc3339(row.get("created_at")),
            servers: Vec::new(),
            selected_charts: charts,
            server_count: row.get::<_, i64>("server_count"),
            active_license_count: row.get::<_, i64>("active_license_count"),
            alert_count: row.get::<_, i64>("alert_count"),
            last_incident_title: inc_title,
            last_incident_started_at: inc_started,
            last_incident_ended_at: inc_ended,
        });
    }

    let server_rows = client
        .query("SELECT * FROM servers ORDER BY name ASC", &[])
        .await
        .map_err(|e| db_error("failed to list admin cluster servers", e))?;

    // The active licence of each listed server is the one the admin server list shows
    // (VEZHA-100: `listed_licences_of_servers`, the entitlement check's predicate), in the same
    // spelling; a server that holds none stays `null` (VEZHA-93).
    let listed_server_ids: Vec<Uuid> = server_rows
        .iter()
        .filter(|row| indices.contains_key(&row.get::<_, Uuid>("cluster_id")))
        .map(|row| row.get::<_, Uuid>("id"))
        .collect();
    let mut licences = listed_licences_of_servers(client, &listed_server_ids)
        .await
        .map_err(|e| db_error("failed to list admin cluster servers", e))?;

    for row in &server_rows {
        let server = server_from_row(row);
        if let Some(index) = indices.get(&server.cluster_id) {
            let mut summary = admin_server_summary_to_response(&server);
            if let Some(licence) = licences.remove(&server.id) {
                summary.active_license_level = Some(licence.level);
                summary.active_license_id = Some(licence.license_id.to_string());
            }
            clusters[*index].servers.push(summary);
        }
    }

    Ok(Json(clusters))
}

pub(crate) async fn load_latest_incidents(
    client: &tokio_postgres::Client,
    cluster_ids: &[Uuid],
) -> Result<HashMap<Uuid, (String, String, Option<String>)>, ApiError> {
    if cluster_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = client
        .query(
            "SELECT DISTINCT ON (cluster_id) \
             cluster_id, title, started_at, ended_at \
             FROM incidents \
             WHERE cluster_id = ANY($1) \
             ORDER BY cluster_id, created_at DESC",
            &[&cluster_ids],
        )
        .await
        .map_err(|e| db_error("failed to load latest incidents", e))?;

    let mut map = HashMap::with_capacity(rows.len());
    for row in &rows {
        let cid: Uuid = row.get("cluster_id");
        let title: String = row.get("title");
        let started_at: Option<Timestamp> = row.try_get("started_at").ok().flatten();
        let ended_at: Option<Timestamp> = row.try_get("ended_at").ok().flatten();
        map.insert(
            cid,
            (
                title,
                started_at.map(to_rfc3339).unwrap_or_default(),
                ended_at.map(to_rfc3339),
            ),
        );
    }
    Ok(map)
}

// ── Admin Servers List ───────────────────────────────────

pub(crate) async fn list_admin_servers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminServerQuery>,
) -> Result<Json<Vec<AdminServerRow>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let owner_id = query.owner_id.as_deref();
    let cluster_id = query.cluster_id.as_deref();
    // the whitelist (VEZHA-1): the raw values go no further than this call
    let sort =
        admin_server_sort::AdminServerSort::parse(query.sort.as_deref(), query.order.as_deref())?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = &state.business_db;
    let Json(mut rows) = {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        list_admin_servers_db(client, owner_id, cluster_id, sort).await?
    };

    // The live sessions come from the agent gateway of THIS node (VEZHA-93), after the connection is given back.
    mark_live_sessions(
        &*state.ports.agents,
        &*state.ports.agent_directory,
        &mut rows,
    )
    .await;
    Ok(Json(rows))
}

/// Sets `activeSshSession` / `activeVncSession` of each row from the live sessions of that server
/// on this node (`AgentGateway::live_session_counts`, VEZHA-149: the terminal and VNC tunnels of
/// the hub's registry plus the sessions the relay opened for the browsers of this node whose
/// agent is on another one; VEZHA-36 O5c: the gateway's sum, each session once): true when at
/// least one is open. A session whose browser socket is on another node of a multi-node
/// deployment is that node's to show, so this is a per-node view (as the dashboard's counters
/// are). Docker-exec tunnels are in neither field (as on the dashboard).
///
/// The same live merge sets `ipMismatchIgnored` (VEZHA-1 TL review, F1): true while an ingress
/// stream of the server on this node is decided Ignore with the reason IP_MISMATCH
/// ([`vezha_application::AgentDirectory::ip_mismatch_ignored`], a read of the hub's ingest state through the agent directory, VEZHA-36 O6,
/// not the gateway's); a server with no stream here is false.
pub(crate) async fn mark_live_sessions(
    gateway: &dyn vezha_application::AgentGateway,
    directory: &dyn vezha_application::AgentDirectory,
    rows: &mut [AdminServerRow],
) {
    for row in rows {
        let Ok(server_id) = Uuid::parse_str(&row.id) else {
            continue;
        };
        let live = gateway.live_session_counts(Some(server_id)).await;
        row.active_ssh_session = live.terminals > 0;
        row.active_vnc_session = live.vnc > 0;
        row.ip_mismatch_ignored = directory.ip_mismatch_ignored(server_id);
    }
}

pub(crate) async fn list_admin_servers_db(
    client: &tokio_postgres::Client,
    owner_id: Option<&str>,
    cluster_id: Option<&str>,
    sort: admin_server_sort::AdminServerSort,
) -> Result<Json<Vec<AdminServerRow>>, ApiError> {
    let owner_uuid = parse_optional_uuid(owner_id)?;
    let cluster_uuid = parse_optional_uuid(cluster_id)?;

    let (where_clause, params) = build_admin_server_where(&owner_uuid, &cluster_uuid);

    let sql = format!(
        "SELECT s.id, s.name, s.alias, s.hostname, s.os, \
         s.cluster_id, s.platform_paused, s.ip_stick_mode, s.pinned_ip, \
         s.ingest_mode, s.created_at, \
         c.name AS cluster_name, \
         c.owner_id, \
         u.email AS owner_email \
         FROM servers s \
         JOIN clusters c ON c.id = s.cluster_id \
         JOIN app_users u ON u.id = c.owner_id \
         {} \
         {}",
        where_clause,
        sort.order_by_sql()
    );

    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| db_error("failed to list admin servers", e))?;

    let server_ids: Vec<Uuid> = rows.iter().map(|row| row.get::<_, Uuid>("id")).collect();
    let mut licences = listed_licences_of_servers(client, &server_ids)
        .await
        .map_err(|e| db_error("failed to list admin servers", e))?;

    let results = rows
        .iter()
        .map(|row| {
            let licence = licences.remove(&row.get::<_, Uuid>("id"));
            admin_server_row_from_db(row, licence)
        })
        .collect();
    Ok(Json(results))
}

/// The licence the admin server list shows as a server's active one (VEZHA-100).
pub(crate) struct ListedLicence {
    /// `licenses.level` as stored (`Level360` and `360` are both in the data).
    pub(crate) level: String,
    pub(crate) license_id: Uuid,
    /// `licenses.end_date` minus the database's today.
    pub(crate) days_remaining: i64,
}

/// The active licence of each of `server_ids` that holds one (the others are absent from the map).
///
/// The assignments of all the servers come in ONE statement, newest activation first, together
/// with the database's own `CURRENT_DATE` (VEZHA-180: the day the agent handshake judges by), and
/// the active one is the first that is in force by
/// [`licence_resolver::first_in_force`], the predicate of the entitlement check: an assignment
/// that has not begun (`activates_at` in the future) is not the active licence, nor is a licence
/// that has not started or has ended, or one that is paused, cancelled, deleted or deactivated.
pub(crate) async fn listed_licences_of_servers(
    client: &tokio_postgres::Client,
    server_ids: &[Uuid],
) -> Result<HashMap<Uuid, ListedLicence>, tokio_postgres::Error> {
    use licence_resolver::{Assignment, first_in_force};

    if server_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = client
        .query(
            "SELECT sla.server_id, sla.license_id, CURRENT_DATE AS db_date, l.level, \
                    l.start_date, l.end_date, l.is_active, \
                    (l.paused_at IS NOT NULL) AS paused, (l.deleted_at IS NOT NULL) AS deleted, \
                    sla.activates_at, (sla.deactivated_at IS NOT NULL) AS deactivated \
             FROM server_license_assignments sla \
             JOIN licenses l ON l.id = sla.license_id \
             WHERE sla.server_id = ANY($1) \
             ORDER BY sla.server_id, sla.activates_at DESC, sla.created_at DESC, sla.id",
            &[&server_ids],
        )
        .await?;

    let mut by_server: HashMap<Uuid, (Vec<Assignment>, Vec<Uuid>)> = HashMap::new();
    let mut db_date: Option<Day> = None;
    for row in &rows {
        db_date = Some(row.get("db_date"));
        let (assignments, license_ids) = by_server.entry(row.get("server_id")).or_default();
        assignments.push(Assignment {
            level: row.get("level"),
            start_date: row.get("start_date"),
            end_date: row.get("end_date"),
            is_active: row.get("is_active"),
            paused: row.get("paused"),
            deleted: row.get("deleted"),
            activates_at: row.get("activates_at"),
            deactivated: row.get("deactivated"),
        });
        license_ids.push(row.get("license_id"));
    }
    let Some(db_date) = db_date else {
        return Ok(HashMap::new());
    };
    Ok(by_server
        .into_iter()
        .filter_map(|(server_id, (assignments, license_ids))| {
            let at = first_in_force(&assignments, db_date)?;
            let held = &assignments[at];
            Some((
                server_id,
                ListedLicence {
                    level: held.level.clone(),
                    license_id: license_ids[at],
                    days_remaining: datetime::days_between(held.end_date, db_date),
                },
            ))
        })
        .collect())
}

pub(crate) fn admin_server_row_from_db(
    row: &tokio_postgres::Row,
    licence: Option<ListedLicence>,
) -> AdminServerRow {
    AdminServerRow {
        id: row.get::<_, Uuid>("id").to_string(),
        name: row.get::<_, String>("name"),
        alias: row.try_get::<_, String>("alias").ok(),
        hostname: row.try_get::<_, String>("hostname").ok(),
        os: row.try_get::<_, String>("os").ok(),
        cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
        cluster_name: row.get("cluster_name"),
        owner_id: row.get::<_, Uuid>("owner_id").to_string(),
        owner_email: row.get("owner_email"),
        platform_paused: row.try_get("platform_paused").unwrap_or(false),
        ip_stick_mode: row.try_get("ip_stick_mode").unwrap_or(true),
        ingest_mode: row
            .try_get("ingest_mode")
            .unwrap_or_else(|_| "Active".to_string()),
        active_license_level: licence.as_ref().map(|l| l.level.clone()),
        active_license_id: licence.as_ref().map(|l| l.license_id.to_string()),
        license_days_remaining: licence.as_ref().map(|l| l.days_remaining),
        active_ssh_session: false,
        active_vnc_session: false,
        pinned_ip: row
            .try_get::<_, Option<String>>("pinned_ip")
            .ok()
            .flatten()
            .filter(|p| !p.is_empty()),
        ip_mismatch_ignored: false,
        created_at: to_rfc3339(row.get("created_at")),
    }
}

pub(crate) fn parse_optional_uuid(value: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    match value {
        Some(v) => Ok(Some(Uuid::parse_str(v).map_err(|_| {
            ApiError::bad_request(0x00FF0001, "invalid UUID parameter")
        })?)),
        None => Ok(None),
    }
}

pub(crate) fn build_admin_server_where<'a>(
    owner_uuid: &'a Option<Uuid>,
    cluster_uuid: &'a Option<Uuid>,
) -> (String, Vec<&'a (dyn tokio_postgres::types::ToSql + Sync)>) {
    let mut clauses = Vec::new();
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = Vec::new();

    if let Some(uid) = owner_uuid {
        params.push(uid);
        clauses.push(format!("c.owner_id = ${}", params.len()));
    }
    if let Some(cid) = cluster_uuid {
        params.push(cid);
        clauses.push(format!("s.cluster_id = ${}", params.len()));
    }

    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    (where_clause, params)
}

// The `is_active` / `is_pending` labels of the licence routes are decided by the DATABASE, from
// its own `CURRENT_DATE`: the date the ingress's licence checks (`grpc_modes::load_licence_facts`) compare
// with. Computing them from the application's UTC date (`datetime::today()`) showed a licence
// the agent is admitted under as inactive or pending, and one that is over as active, for
// hours every day whenever the database's time zone is not UTC (VEZHA-180). These are macros
// so that a query can `concat!` them in. Use them in every query that feeds
// `license_response_from_row` / `assignment_response_from_row`.

/// The condition "this licence licenses a server today" for the `licenses` row aliased `$alias`
/// (BERSERK fix batch 1, VEZHA-76): the licence-side conditions of `licence_resolver::in_force`
/// (`is_active`, not paused, not deleted, `start_date <= today <= end_date`; a cancel also sets
/// `cancelled_at`), on the DATABASE's `CURRENT_DATE`. An assignment statement releases the
/// server's previous assignment only when the NEW licence passes this, so the server is never
/// left with no licence today.
macro_rules! licence_in_force_today {
    ($alias:literal) => {
        concat!(
            $alias,
            ".is_active AND ",
            $alias,
            ".paused_at IS NULL AND ",
            $alias,
            ".cancelled_at IS NULL AND ",
            $alias,
            ".deleted_at IS NULL AND ",
            $alias,
            ".start_date <= CURRENT_DATE AND ",
            $alias,
            ".end_date >= CURRENT_DATE"
        )
    };
}

// VEZHA-37 H8: the licence routes moved to `http/licences.rs`, which is declared before this macro: a
// `macro_rules!` is in scope by TEXT only below its definition, so the three macros are also importable by path.
pub(crate) use licence_in_force_today;

/// A `licenses` row's label: not paused, cancelled or deleted, and today within its dates.
macro_rules! license_is_active_today {
    () => {
        "(paused_at IS NULL AND cancelled_at IS NULL AND deleted_at IS NULL \
          AND start_date <= CURRENT_DATE AND end_date >= CURRENT_DATE) AS is_active_today"
    };
}

pub(crate) use license_is_active_today;

/// A `server_license_assignments sla` row's label: not deactivated and not yet activated.
macro_rules! assignment_is_pending_today {
    () => {
        "(sla.deactivated_at IS NULL AND sla.activates_at > CURRENT_DATE) AS is_pending_today"
    };
}

pub(crate) use assignment_is_pending_today;

pub(crate) async fn admin_list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            concat!(
                "SELECT sla.id, sla.server_id, sla.license_id, \
                        sla.activates_at, sla.deactivated_at, ",
                assignment_is_pending_today!(),
                ", l.level, l.duration_months, l.end_date \
                 FROM server_license_assignments sla \
                 JOIN licenses l ON l.id = sla.license_id \
                 WHERE sla.server_id = $1 \
                 ORDER BY sla.activates_at DESC"
            ),
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to list license assignments", e))?;

    Ok(Json(
        rows.iter().map(assignment_response_from_row).collect(),
    ))
}

pub(crate) fn validate_customer_sort_col(field: &str) -> &'static str {
    match field {
        "email" => "u.email",
        "name" => "u.name",
        "createdAt" | "created_at" => "u.created_at",
        "clusterCount" | "cluster_count" => "cluster_count",
        "serverCount" | "server_count" => "server_count",
        "licenseCount" | "license_count" => "license_count",
        _ => "u.created_at",
    }
}

pub(crate) fn validate_sort_dir(order: &str) -> &'static str {
    match order.to_uppercase().as_str() {
        "ASC" | "ASCEND" => "ASC",
        "DESC" | "DESCEND" => "DESC",
        _ => "DESC",
    }
}

pub(crate) async fn list_admin_customers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<CustomerListQuery>,
) -> Result<Json<CustomerListResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    // Checked before the database is touched (VEZHA-193), so a bad bound is the 400 whatever the
    // state of the pool.
    let from = parse_customer_list_bound(query.from.as_deref(), CUSTOMER_LIST_FROM_INVALID)?;
    let to = parse_customer_list_bound(query.to.as_deref(), CUSTOMER_LIST_TO_INVALID)?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    list_admin_customers_db(client, &query, from, to).await
}

/// The fixed texts of the 400 for an unreadable `from` / `to` of the customer list: they name the
/// parameter and the format that is accepted, never the reader or the value.
pub(crate) const CUSTOMER_LIST_FROM_INVALID: &str = "invalid from: expected an RFC 3339 date-time";

pub(crate) const CUSTOMER_LIST_TO_INVALID: &str = "invalid to: expected an RFC 3339 date-time";

/// One bound of the customer list (`from` / `to`, VEZHA-193): absent or empty = no filter, strict
/// RFC 3339 (`datetime::parse_rfc3339`: a date-time with an offset or `Z`, a fraction allowed) = the
/// instant, anything else (also a blank, a date without a time, an offset without a colon) = 400
/// `codes::ERR_CUSTOMER_LIST_BOUND_INVALID` with `invalid_text`. Until VEZHA-193 such a value was
/// read by a permissive reader and, when even that failed, silently dropped.
pub(crate) fn parse_customer_list_bound(
    value: Option<&str>,
    invalid_text: &'static str,
) -> Result<Option<Timestamp>, ApiError> {
    match value {
        // The reader is chrono-compatible (shared with other routes, golden-tested against chrono) and
        // so takes U+2212 (the Unicode minus) as the sign of an offset, which Postgres and RFC 3339
        // refuse: this route's contract is the Postgres/ISO reading, so it is refused here (QA, VEZHA-193).
        Some(s) if !s.is_empty() && !s.contains('\u{2212}') => {
            datetime::parse_rfc3339(s).map(Some).ok_or_else(|| {
                ApiError::bad_request(codes::ERR_CUSTOMER_LIST_BOUND_INVALID, invalid_text)
            })
        }
        Some(s) if !s.is_empty() => Err(ApiError::bad_request(
            codes::ERR_CUSTOMER_LIST_BOUND_INVALID,
            invalid_text,
        )),
        _ => Ok(None),
    }
}

pub(crate) async fn list_admin_customers_db(
    client: &tokio_postgres::Client,
    query: &CustomerListQuery,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
) -> Result<Json<CustomerListResponse>, ApiError> {
    let window = pagination::page_window_u32(
        query.page,
        query.page_size,
        50,
        pagination::LIST_MAX_PAGE_SIZE,
    );
    let (page, page_size) = (window.page_u32(), window.page_size_u32());
    let (limit, offset) = (window.page_size, window.offset);
    let search: Option<String> = query
        .search
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(escape_like);
    let search = search.as_deref();

    let col = query
        .sort_field
        .as_deref()
        .map(validate_customer_sort_col)
        .unwrap_or("u.created_at");
    let dir = query
        .sort_order
        .as_deref()
        .map(validate_sort_dir)
        .unwrap_or("DESC");

    let has_licenses = table_exists(client, "licenses").await?;
    let license_join = if has_licenses {
        "LEFT JOIN (\
             SELECT customer_id, COUNT(*)::BIGINT AS cnt \
             FROM licenses WHERE deleted_at IS NULL \
             GROUP BY customer_id\
         ) lc ON lc.customer_id = u.id"
    } else {
        ""
    };
    let license_col = if has_licenses {
        "COALESCE(lc.cnt, 0)"
    } else {
        "0::BIGINT"
    };

    let deleted_clause = if query.include_deleted {
        ""
    } else {
        " AND u.deleted_at IS NULL"
    };

    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT AS total FROM app_users u \
         WHERE ($1::TEXT IS NULL \
                OR u.email ILIKE '%' || $1 || '%' \
                OR u.name ILIKE '%' || $1 || '%') \
           AND ($2::TIMESTAMPTZ IS NULL OR u.created_at >= $2) \
           AND ($3::TIMESTAMPTZ IS NULL OR u.created_at <= $3)\
           {deleted_clause}"
    );
    let total_row = client
        .query_one(&count_sql, &[&search, &from, &to])
        .await
        .map_err(|e| db_error("failed to count customers", e))?;
    let total_i64: i64 = total_row.get("total");
    let total = total_i64.clamp(0, i64::from(u32::MAX)) as u32;

    let data_sql = format!(
        "SELECT u.id, u.email, u.name, u.is_admin, u.created_at, \
                u.blocked_at, u.deleted_at, \
                COALESCE(cc.cnt, 0) AS cluster_count, \
                COALESCE(sc.cnt, 0) AS server_count, \
                {license_col} AS license_count, \
                0::BIGINT AS active_ssh_sessions, \
                0::BIGINT AS active_vnc_sessions \
         FROM app_users u \
         LEFT JOIN (\
             SELECT owner_id, COUNT(*)::BIGINT AS cnt \
             FROM clusters GROUP BY owner_id\
         ) cc ON cc.owner_id = u.id \
         LEFT JOIN (\
             SELECT cl.owner_id, COUNT(*)::BIGINT AS cnt \
             FROM servers sv \
             JOIN clusters cl ON cl.id = sv.cluster_id \
             GROUP BY cl.owner_id\
         ) sc ON sc.owner_id = u.id \
         {license_join} \
         WHERE ($1::TEXT IS NULL \
                OR u.email ILIKE '%' || $1 || '%' \
                OR u.name ILIKE '%' || $1 || '%') \
           AND ($2::TIMESTAMPTZ IS NULL OR u.created_at >= $2) \
           AND ($3::TIMESTAMPTZ IS NULL OR u.created_at <= $3)\
           {deleted_clause} \
         ORDER BY {col} {dir} \
         LIMIT $4 OFFSET $5"
    );
    let rows = client
        .query(&data_sql, &[&search, &from, &to, &limit, &offset])
        .await
        .map_err(|e| db_error("failed to list customers", e))?;

    let items = rows
        .iter()
        .map(|row| {
            let blocked_at: Option<Timestamp> = row.get("blocked_at");
            let deleted_at: Option<Timestamp> = row.get("deleted_at");
            CustomerRowResponse {
                id: row.get::<_, Uuid>("id").to_string(),
                email: row.get("email"),
                name: row.get("name"),
                is_platform_admin: row.get("is_admin"),
                created_at: to_rfc3339(row.get("created_at")),
                cluster_count: row.get("cluster_count"),
                server_count: row.get("server_count"),
                license_count: row.get("license_count"),
                active_ssh_sessions: row.get("active_ssh_sessions"),
                active_vnc_sessions: row.get("active_vnc_sessions"),
                blocked_at: blocked_at.map(to_rfc3339),
                deleted_at: deleted_at.map(to_rfc3339),
            }
        })
        .collect();

    Ok(Json(CustomerListResponse {
        total,
        page,
        page_size,
        items,
    }))
}

pub(crate) async fn list_customer_licenses(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<Json<Vec<LicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let customer_id = parse_uuid(&customer_id)?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503 (it was a 200 with
    // an empty list).
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    if !table_exists(client, "licenses").await? {
        return Ok(Json(Vec::new()));
    }

    let rows = client
        .query(
            concat!(
                "SELECT id, customer_id, level, start_date, duration_months, end_date, \
                 paused_at, pause_reason, created_by_user_id, created_at, \
                 cancelled_at, cancel_reason, cancel_comment, deleted_at, ",
                license_is_active_today!(),
                " FROM licenses \
                 WHERE customer_id = $1 AND deleted_at IS NULL \
                 ORDER BY created_at DESC"
            ),
            &[&customer_id],
        )
        .await
        .map_err(|err| db_error("failed to list customer licenses", err))?;

    let licenses = rows.iter().map(license_response_from_row).collect();
    Ok(Json(licenses))
}

pub(crate) async fn stream_admin_dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    // VEZHA-144: the Origin first, before the credential is read (one check, four upgrade routes).
    require_allowed_ws_origin(&state, &headers)?;
    // VEZHA-143 (and VEZHA-99): the credential is the Authorization header or the auth cookie,
    // read by the function the tunnels use (`extract_bearer_token`, via `extract_streaming_token`).
    // The `?token=` query string is not read at all: a request that carries its token only there
    // is a request without a credential (401, nothing upgraded), and the token never reaches a
    // response or a log line because nothing here touches the query.
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| ApiError::unauthorized(0x0008000A, "missing bearer token"))?;
    let auth = require_user_from_token(&state, token).await?;
    if !auth.is_admin {
        return Err(ApiError::forbidden(
            0x0008000B,
            "platform admin role is required",
        ));
    }

    // its own counter (`acquire_dashboard`): the dashboards of an administrator do not take the
    // slots of their terminals, and the terminals do not refuse the dashboard
    let stream_permit = state.abuse.acquire_dashboard(auth.user_id)?;
    let user_id = auth.user_id;
    let watchdog_state = state.clone();
    let app_state = state.clone();
    Ok(ws
        .on_upgrade(move |socket| async move {
            let _stream_permit = stream_permit;
            run_ws_with_session_watchdog(
                watchdog_state,
                user_id,
                SessionRecheck::PlatformAdmin,
                stream_admin_dashboard_socket(socket, app_state),
            )
            .await;
        })
        .into_response())
}

pub(crate) async fn stream_admin_dashboard_socket(mut socket: WebSocket, state: Arc<AppState>) {
    loop {
        let snapshot = match build_admin_dashboard_snapshot(&state).await {
            Ok(snapshot) => snapshot,
            Err(err) => {
                error!(?err, "failed to build admin dashboard snapshot");
                break;
            }
        };

        let payload = match serde_json::to_string(&snapshot) {
            Ok(payload) => payload,
            Err(err) => {
                error!(?err, "failed to serialize admin dashboard snapshot");
                break;
            }
        };

        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }

        let sleep = tokio::time::sleep(StdDuration::from_secs(3));
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

pub(crate) async fn build_admin_dashboard_snapshot(
    state: &AppState,
) -> Result<AdminDashboardSnapshotResponse, ApiError> {
    // VEZHA-33 D3: the database is the only source; without one the pool's 503 (the dashboard
    // socket then ends like it does on a failing snapshot).
    let pool = &state.business_db;
    // VEZHA-33 D3 QA F4 (N2): the metrics count is taken BEFORE the business connection, so no
    // business connection is held while this tick waits for a metrics one (200 ticks beside the
    // ordinary requests held the whole business pool of 10 behind the metrics pool of 4).
    let online_servers = count_online_servers(state).await;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    build_admin_dashboard_snapshot_db(client, state, online_servers).await
}

/// Servers with a metric sample within 120 s, from the metrics database (0 without one, and when
/// it cannot be reached or asked).
pub(crate) async fn count_online_servers(state: &AppState) -> i64 {
    if let Some(ref met_pool) = state.metrics_db {
        match met_pool.get().await {
            Ok(mdb) => mdb
                .query_one(
                    "SELECT COUNT(DISTINCT server_id)::BIGINT AS cnt \
                     FROM metric_samples \
                     WHERE recorded_at > NOW() - INTERVAL '120 seconds'",
                    &[],
                )
                .await
                .map(|r| r.get::<_, i64>("cnt"))
                .unwrap_or(0),
            Err(_) => 0,
        }
    } else {
        0
    }
}

pub(crate) async fn build_admin_dashboard_snapshot_db(
    client: &tokio_postgres::Client,
    state: &AppState,
    online_servers: i64,
) -> Result<AdminDashboardSnapshotResponse, ApiError> {
    let total_users = query_count(client, "SELECT COUNT(*)::BIGINT FROM app_users").await?;
    let total_admins = query_count(
        client,
        "SELECT COUNT(*)::BIGINT FROM app_users WHERE is_admin = TRUE",
    )
    .await?;
    let total_clusters = query_count(client, "SELECT COUNT(*)::BIGINT FROM clusters").await?;
    let total_servers = query_count(client, "SELECT COUNT(*)::BIGINT FROM servers").await?;
    let total_customers = total_users - total_admins;

    let rows = client
        .query(
            "SELECT COALESCE(u.license_level, 'Free') AS license_level, \
             COUNT(s.id)::BIGINT AS server_count \
             FROM servers s \
             JOIN clusters c ON c.id = s.cluster_id \
             JOIN app_users u ON u.id = c.owner_id \
             GROUP BY COALESCE(u.license_level, 'Free')",
            &[],
        )
        .await
        .map_err(|err| db_error("failed to build servers-by-license snapshot", err))?;

    let mut servers_by_license = HashMap::new();
    for row in &rows {
        servers_by_license.insert(
            row.get::<_, String>("license_level"),
            row.get::<_, i64>("server_count"),
        );
    }

    // The live terminal / VNC sessions are counted from the gateway's tunnels (the hub's registry plus the relay's own sessions), one
    // entry per session (VEZHA-149), not from the audit log: an open/close row pair cannot tell two
    // concurrent sessions of one user and server apart, VNC writes no audit row, and a session
    // that died with its process never got a close row.
    let live = state.ports.agents.live_session_counts(None).await;

    Ok(AdminDashboardSnapshotResponse {
        total_users,
        total_admins,
        total_customers,
        total_clusters,
        total_servers,
        online_servers,
        servers_by_license,
        active_terminal_sessions: live.terminals,
        active_vnc_sessions: live.vnc,
    })
}

pub(crate) async fn query_count(
    client: &tokio_postgres::Client,
    sql: &str,
) -> Result<i64, ApiError> {
    let row = client
        .query_one(sql, &[])
        .await
        .map_err(|err| db_error("failed to query dashboard count", err))?;
    Ok(row.get::<_, i64>(0))
}

// The geo block routes (VEZHA-33 D3): the database is the only source. A pool with no connection
// answers its 503 `0x00090001`; nothing is mirrored (there are no maps): the next request reads what
// the database holds, whichever replica wrote it.
pub(crate) async fn get_geo_blocks_by_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
) -> Result<Json<Vec<GeoBlockResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, customer_id, level, code, created_at \
             FROM geo_blocks \
             WHERE customer_id = $1 \
             ORDER BY created_at ASC",
            &[&user_id],
        )
        .await
        .map_err(|err| db_error("failed to list geo blocks", err))?;

    let geo_blocks = rows
        .iter()
        .map(geo_block_from_row)
        .map(|block| geo_block_to_response(&block))
        .collect();
    Ok(Json(geo_blocks))
}

pub(crate) async fn list_global_geo_blocks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<GlobalGeoBlockResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let rows = client
        .query(
            "SELECT id, level, code, block_type, created_at \
             FROM global_geo_blocks ORDER BY created_at ASC",
            &[],
        )
        .await
        .map_err(|e| db_error("failed to list global geo blocks", e))?;

    let items: Vec<GlobalGeoBlockResponse> = rows
        .iter()
        .map(global_geo_block_from_row)
        .map(|b| global_geo_block_to_response(&b))
        .collect();
    Ok(Json(items))
}
