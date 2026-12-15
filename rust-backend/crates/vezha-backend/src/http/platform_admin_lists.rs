// VEZHA-37: the platform-admin lists (slice H7).
//
// VEZHA-29 S-RAW-9: this file holds NO SQL and no database handle. What the lists, the admin dashboard, the geo-block reads and the
// licence reads of the platform administrator read is the `PlatformAdminRead` port (the application crate; the adapter is
// `PgPlatformAdminRead`): the handlers ask it, and make the responses of what it answers. The answers' texts, codes and orders are the
// ones the statements gave (`platform_admin_sraw9_xdiff_tests` records the whole matrix against the tree before the move).

use crate::*;
use vezha_application::PlatformAdminRead;
use vezha_application::platform_admin_read::{
    AdminAccount, AdminServerFilter, CustomerFilter, CustomerLicence, CustomerPageQuery,
    CustomerSortField, ServerAssignment, ServerScope, SortDirection, listed_licences,
};

/// The window of the online-server count of the dashboard: a metric sample within this many seconds says the server is online.
pub(crate) const ONLINE_SERVER_WINDOW_SECS: u32 = 120;

/// The response row of an account of the admin's list of users.
pub(crate) fn admin_account_to_response(account: &AdminAccount) -> UserLicenseResponse {
    UserLicenseResponse {
        id: account.id.to_string(),
        email: account.email.clone(),
        name: account.name.clone(),
        is_platform_admin: account.is_admin,
        license_level: account.license_level.clone(),
        license_expires_at: account.license_expires_at.map(to_rfc3339),
        platform_paused: account.platform_paused,
        ip_mismatch_policy: account.ip_mismatch_policy.clone(),
        created_at: to_rfc3339(account.created_at),
        is_in_grace_period: false,
        effective_license_level: account.license_level.clone(),
        blocked_at: account.blocked_at.map(to_rfc3339),
    }
}

pub(crate) async fn list_admin_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserLicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let accounts = state
        .ports
        .platform_admin_read
        .list_accounts()
        .await
        .map_err(|err| repo_read_api_error("failed to list platform-admin users", err))?;
    Ok(Json(
        accounts.iter().map(admin_account_to_response).collect(),
    ))
}

pub(crate) async fn list_admin_clusters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminClusterQuery>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503.
    let owner = match query.owner_id.as_deref() {
        Some(id) => Some(
            Uuid::parse_str(id)
                .map_err(|_| ApiError::bad_request(0x00080001, "invalid ownerId"))?,
        ),
        None => None,
    };
    admin_clusters(&*state.ports.platform_admin_read, owner).await
}

/// The clusters of the admin's list (of `owner`, or all), each with its counts, its latest incident and its servers with the licence
/// each holds: the four reads of the port, in the order of the four statements of before, each with the text of its own failure.
pub(crate) async fn admin_clusters(
    read: &dyn PlatformAdminRead,
    owner: Option<Uuid>,
) -> Result<Json<Vec<AdminClusterDetailResponse>>, ApiError> {
    let rows = read
        .list_clusters(owner)
        .await
        .map_err(|e| repo_read_api_error("failed to list admin clusters", e))?;

    let cluster_ids: Vec<Uuid> = rows.iter().map(|c| c.id).collect();

    let incident_map = if cluster_ids.is_empty() {
        HashMap::new()
    } else {
        read.latest_incidents(&cluster_ids)
            .await
            .map_err(|e| repo_read_api_error("failed to load latest incidents", e))?
    };

    let mut clusters = Vec::with_capacity(rows.len());
    let mut indices = HashMap::with_capacity(rows.len());
    for row in &rows {
        let charts =
            deserialize_selected_charts(row.selected_charts_json.as_deref()).unwrap_or_default();

        // (a started instant that is NULL is the empty text, as it always was; an ended one is absent)
        let (inc_title, inc_started, inc_ended) = match incident_map.get(&row.id) {
            Some(inc) => (
                Some(inc.title.clone()),
                Some(inc.started_at.map(to_rfc3339).unwrap_or_default()),
                inc.ended_at.map(to_rfc3339),
            ),
            None => (None, None, None),
        };

        let index = clusters.len();
        indices.insert(row.id, index);

        clusters.push(AdminClusterDetailResponse {
            id: row.id.to_string(),
            name: row.name.clone(),
            owner_id: row.owner_id.to_string(),
            owner_email: row.owner_email.clone(),
            customer_id: row.owner_id.to_string(),
            customer_name: row.owner_name.clone(),
            created_at: to_rfc3339(row.created_at),
            servers: Vec::new(),
            selected_charts: charts,
            server_count: row.server_count,
            active_license_count: row.active_license_count,
            alert_count: row.alert_count,
            last_incident_title: inc_title,
            last_incident_started_at: inc_started,
            last_incident_ended_at: inc_ended,
        });
    }

    // every server has its cluster: the list of ALL clusters reads every server, the list of one owner the servers of its clusters
    let scope = if owner.is_some() {
        ServerScope::Clusters(cluster_ids)
    } else {
        ServerScope::All
    };
    let inside = read
        .cluster_servers(scope)
        .await
        .map_err(|e| repo_read_api_error("failed to list admin cluster servers", e))?;

    // The active licence of each listed server is the one the admin server list shows
    // (VEZHA-100: `listed_licences`, the entitlement check's predicate), in the same
    // spelling; a server that holds none stays `null` (VEZHA-93).
    let mut licences = listed_licences(&inside.assignments);

    for server in &inside.servers {
        if let Some(index) = indices.get(&server.cluster_id) {
            let mut summary = admin_server_summary_to_response(server);
            if let Some(licence) = licences.remove(&server.id) {
                summary.active_license_level = Some(licence.level);
                summary.active_license_id = Some(licence.license_id.to_string());
            }
            clusters[*index].servers.push(summary);
        }
    }

    Ok(Json(clusters))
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
    let Json(mut rows) = admin_servers(
        &*state.ports.platform_admin_read,
        owner_id,
        cluster_id,
        sort,
    )
    .await?;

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

/// The sort of the route as the `PlatformAdminRead` port takes it: the pair of enums, one of the six orders the adapter builds as typed
/// `order` calls (it was six constant `ORDER BY` texts of `admin_server_sort.rs`). Nothing the caller sent is part of it.
pub(crate) fn server_sort_port(
    sort: admin_server_sort::AdminServerSort,
) -> vezha_application::platform_admin_read::ServerSort {
    use admin_server_sort::{SortKey, SortOrder};
    use vezha_application::platform_admin_read::{ServerSort, ServerSortKey};
    ServerSort {
        key: match sort.key {
            SortKey::Customer => ServerSortKey::Customer,
            SortKey::Cluster => ServerSortKey::Cluster,
            SortKey::Name => ServerSortKey::Name,
        },
        direction: match sort.order {
            SortOrder::Asc => SortDirection::Asc,
            SortOrder::Desc => SortDirection::Desc,
        },
    }
}

/// The servers of the admin's list that `filter` admits, in the order of `sort`, each with the licence it holds. The two ids are read
/// FIRST (a bad one is the 400 `0x00FF0001`, whatever the database), then the one read of the port.
pub(crate) async fn admin_servers(
    read: &dyn PlatformAdminRead,
    owner_id: Option<&str>,
    cluster_id: Option<&str>,
    sort: admin_server_sort::AdminServerSort,
) -> Result<Json<Vec<AdminServerRow>>, ApiError> {
    let owner = parse_optional_uuid(owner_id)?;
    let cluster = parse_optional_uuid(cluster_id)?;

    let list = read
        .list_servers(AdminServerFilter { owner, cluster }, server_sort_port(sort))
        .await
        .map_err(|e| repo_read_api_error("failed to list admin servers", e))?;

    let mut licences = listed_licences(&list.assignments);
    let results = list
        .servers
        .iter()
        .map(|server| admin_server_row(server, licences.remove(&server.id)))
        .collect();
    Ok(Json(results))
}

pub(crate) fn admin_server_row(
    server: &vezha_application::platform_admin_read::AdminServer,
    licence: Option<vezha_application::platform_admin_read::ListedLicence>,
) -> AdminServerRow {
    AdminServerRow {
        id: server.id.to_string(),
        name: server.name.clone(),
        alias: server.alias.clone(),
        hostname: server.hostname.clone(),
        os: server.os.clone(),
        cluster_id: server.cluster_id.to_string(),
        cluster_name: server.cluster_name.clone(),
        owner_id: server.owner_id.to_string(),
        owner_email: server.owner_email.clone(),
        platform_paused: server.platform_paused,
        ip_stick_mode: server.ip_stick_mode,
        ingest_mode: server.ingest_mode.clone(),
        active_license_level: licence.as_ref().map(|l| l.level.clone()),
        active_license_id: licence.as_ref().map(|l| l.license_id.to_string()),
        license_days_remaining: licence.as_ref().map(|l| l.days_remaining),
        active_ssh_session: false,
        active_vnc_session: false,
        pinned_ip: server.pinned_ip.clone().filter(|p| !p.is_empty()),
        ip_mismatch_ignored: false,
        created_at: to_rfc3339(server.created_at),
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

/// The response row of a licence assignment of a server.
pub(crate) fn assignment_response(row: &ServerAssignment) -> ServerLicenseAssignmentResponse {
    ServerLicenseAssignmentResponse {
        id: row.id.to_string(),
        server_id: row.server_id.to_string(),
        license_id: row.license_id.to_string(),
        activates_at: datetime::day_to_string(row.activates_at),
        deactivated_at: row.deactivated_at.map(datetime::day_to_string),
        is_pending: row.is_pending_today,
        level: row.level.clone(),
        duration_months: row.duration_months,
        end_date: datetime::day_to_string(row.end_date),
    }
}

pub(crate) async fn admin_list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let rows = state
        .ports
        .platform_admin_read
        .server_assignments(server_id)
        .await
        .map_err(|e| repo_read_api_error("failed to list license assignments", e))?;

    Ok(Json(rows.iter().map(assignment_response).collect()))
}

/// The sort field of the customers list: a whitelist of the names the frontend sends (a camelCase and a snake_case spelling of each),
/// anything else is the creation time. Nothing the caller sent reaches the store but through this enum.
pub(crate) fn customer_sort_field(field: &str) -> CustomerSortField {
    match field {
        "email" => CustomerSortField::Email,
        "name" => CustomerSortField::Name,
        "createdAt" | "created_at" => CustomerSortField::CreatedAt,
        "clusterCount" | "cluster_count" => CustomerSortField::ClusterCount,
        "serverCount" | "server_count" => CustomerSortField::ServerCount,
        "licenseCount" | "license_count" => CustomerSortField::LicenseCount,
        _ => CustomerSortField::CreatedAt,
    }
}

/// The direction of the customers list: `ASC` / `ASCEND` and `DESC` / `DESCEND` in any letter case, anything else (and an absent
/// `sortOrder`) descending.
pub(crate) fn sort_direction(order: &str) -> SortDirection {
    match order.to_uppercase().as_str() {
        "ASC" | "ASCEND" => SortDirection::Asc,
        "DESC" | "DESCEND" => SortDirection::Desc,
        _ => SortDirection::Desc,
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
    admin_customers(&*state.ports.platform_admin_read, &query, from, to).await
}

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

/// One page of the customers list: the total of what the filter admits, then the page (two reads, in that order, as before).
pub(crate) async fn admin_customers(
    read: &dyn PlatformAdminRead,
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
    let filter = CustomerFilter {
        search: query
            .search
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        from,
        to,
        include_deleted: query.include_deleted,
    };

    let total_i64 = read
        .count_customers(&filter)
        .await
        .map_err(|e| repo_read_api_error("failed to count customers", e))?;
    let total = total_i64.clamp(0, i64::from(u32::MAX)) as u32;

    let rows = read
        .list_customers(&CustomerPageQuery {
            filter,
            sort: query
                .sort_field
                .as_deref()
                .map(customer_sort_field)
                .unwrap_or_default(),
            direction: query
                .sort_order
                .as_deref()
                .map(sort_direction)
                .unwrap_or(SortDirection::Desc),
            limit: window.page_size,
            offset: window.offset,
        })
        .await
        .map_err(|e| repo_read_api_error("failed to list customers", e))?;

    let items = rows
        .iter()
        .map(|row| CustomerRowResponse {
            id: row.id.to_string(),
            email: row.email.clone(),
            name: row.name.clone(),
            is_platform_admin: row.is_admin,
            created_at: to_rfc3339(row.created_at),
            cluster_count: row.cluster_count,
            server_count: row.server_count,
            license_count: row.license_count,
            // the live sessions of a customer are not counted here (they never were: the columns have always been 0)
            active_ssh_sessions: 0,
            active_vnc_sessions: 0,
            blocked_at: row.blocked_at.map(to_rfc3339),
            deleted_at: row.deleted_at.map(to_rfc3339),
        })
        .collect();

    Ok(Json(CustomerListResponse {
        total,
        page,
        page_size,
        items,
    }))
}

/// The response row of a licence of a customer; `is_active` is the database's label (its `CURRENT_DATE`, VEZHA-180), not the
/// application's UTC date.
pub(crate) fn customer_licence_response(row: &CustomerLicence) -> LicenseResponse {
    LicenseResponse {
        id: row.id.to_string(),
        customer_id: row.customer_id.to_string(),
        level: row.level.clone(),
        start_date: datetime::day_to_string(row.start_date),
        duration_months: row.duration_months,
        end_date: datetime::day_to_string(row.end_date),
        paused_at: row.paused_at.map(to_rfc3339),
        pause_reason: row.pause_reason.clone(),
        created_by_user_id: row.created_by_user_id.to_string(),
        created_at: to_rfc3339(row.created_at),
        is_active: row.is_active_today,
        cancelled_at: row.cancelled_at.map(to_rfc3339),
        cancel_reason: row.cancel_reason.clone(),
        cancel_comment: row.cancel_comment.clone(),
        deleted_at: row.deleted_at.map(to_rfc3339),
    }
}

pub(crate) async fn list_customer_licenses(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<Json<Vec<LicenseResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let customer_id = parse_uuid(&customer_id)?;

    // VEZHA-33 D3: the database is the only source; without one the pool's 503 (it was a 200 with
    // an empty list). A deployment without the `licenses` table lists none (the port says so).
    let rows = state
        .ports
        .platform_admin_read
        .customer_licences(customer_id)
        .await
        .map_err(|err| repo_read_api_error("failed to list customer licenses", err))?;

    Ok(Json(rows.iter().map(customer_licence_response).collect()))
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
    // VEZHA-33 D3 QA F4 (N2): the metrics count is taken BEFORE the business connection, so no
    // business connection is held while this tick waits for a metrics one (200 ticks beside the
    // ordinary requests held the whole business pool of 10 behind the metrics pool of 4). Since S-RAW-9
    // every read of the port takes its connection and gives it back before it returns, so none is held across the two.
    let online_servers = count_online_servers(state).await;
    admin_dashboard_snapshot(&*state.ports.platform_admin_read, state, online_servers).await
}

/// Servers with a metric sample within [`ONLINE_SERVER_WINDOW_SECS`], from the metrics database (0 without one, and when it cannot be
/// reached or asked).
pub(crate) async fn count_online_servers(state: &AppState) -> i64 {
    state
        .ports
        .platform_admin_read
        .online_servers(ONLINE_SERVER_WINDOW_SECS)
        .await
        .unwrap_or(0)
}

/// The snapshot of the admin dashboard: the counts, the servers by the licence level of their owner, and the live sessions of the gateway.
pub(crate) async fn admin_dashboard_snapshot(
    read: &dyn PlatformAdminRead,
    state: &AppState,
    online_servers: i64,
) -> Result<AdminDashboardSnapshotResponse, ApiError> {
    let counts = read
        .entity_counts()
        .await
        .map_err(|e| repo_read_api_error("failed to query dashboard count", e))?;
    let total_customers = counts.users - counts.admins;

    let levels = read
        .servers_by_license()
        .await
        .map_err(|e| repo_read_api_error("failed to build servers-by-license snapshot", e))?;
    let servers_by_license: HashMap<String, i64> = levels.into_iter().collect();

    // The live terminal / VNC sessions are counted from the gateway's tunnels (the hub's registry plus the relay's own sessions), one
    // entry per session (VEZHA-149), not from the audit log: an open/close row pair cannot tell two
    // concurrent sessions of one user and server apart, VNC writes no audit row, and a session
    // that died with its process never got a close row.
    let live = state.ports.agents.live_session_counts(None).await;

    Ok(AdminDashboardSnapshotResponse {
        total_users: counts.users,
        total_admins: counts.admins,
        total_customers,
        total_clusters: counts.clusters,
        total_servers: counts.servers,
        online_servers,
        servers_by_license,
        active_terminal_sessions: live.terminals,
        active_vnc_sessions: live.vnc,
    })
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

    let blocks = state
        .ports
        .platform_admin_read
        .geo_blocks_of(user_id)
        .await
        .map_err(|err| repo_read_api_error("failed to list geo blocks", err))?;

    Ok(Json(
        blocks
            .iter()
            .map(|block| GeoBlockResponse {
                id: block.id.to_string(),
                customer_id: block.customer_id.to_string(),
                level: block.level.clone(),
                code: block.code.clone(),
                created_at: to_rfc3339(block.created_at),
            })
            .collect(),
    ))
}

pub(crate) async fn list_global_geo_blocks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<GlobalGeoBlockResponse>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let blocks = state
        .ports
        .platform_admin_read
        .global_geo_blocks()
        .await
        .map_err(|e| repo_read_api_error("failed to list global geo blocks", e))?;

    Ok(Json(
        blocks
            .iter()
            .map(|b| GlobalGeoBlockResponse {
                id: b.id.to_string(),
                level: b.level.clone(),
                code: b.code.clone(),
                block_type: b.block_type.clone(),
                created_at: to_rfc3339(b.created_at),
            })
            .collect(),
    ))
}
