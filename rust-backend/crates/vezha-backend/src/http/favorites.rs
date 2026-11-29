// VEZHA-37: process favorites (slice H8).

use crate::*;
use vezha_domain::access::cluster_role_rank;

/// `$1`..`$5` the favourite (id, user, cluster, pattern, display name), `$6` the client
/// address. `ON CONFLICT DO NOTHING` inserts nothing for a duplicate and then writes no audit
/// row; the number of rows written (`0` or `1`) is the route's "was it inserted".
pub(crate) const CREATE_PROCESS_FAVORITE_SQL: &str = "\
WITH ins AS ( \
  INSERT INTO process_favorites (id, user_id, cluster_id, cmdline_pattern, display_name) \
  VALUES ($1, $2, $3, $4, $5) \
  ON CONFLICT DO NOTHING \
  RETURNING id, user_id, cluster_id, display_name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), ins.cluster_id, ins.user_id, 'CreateProcessFavorite', 'ProcessFavorite', ins.id, \
         jsonb_build_object('name', left(ins.display_name, 64)), $6::text \
  FROM ins \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM ins";

/// `$1` the favourite, `$2` the actor, `$3` the client address.
pub(crate) const DELETE_PROCESS_FAVORITE_SQL: &str = "\
WITH del AS ( \
  DELETE FROM process_favorites WHERE id = $1::uuid \
  RETURNING id, cluster_id, display_name \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), del.cluster_id, $2::uuid, 'DeleteProcessFavorite', 'ProcessFavorite', del.id, \
         jsonb_build_object('name', left(del.display_name, 64)), $3::text \
  FROM del \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

// ── TASK-029-D: Process favorites CRUD ──────────────────────────

pub(crate) async fn list_process_favorites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ProcessFavoriteResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let cluster_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    let owner_id = cluster_row
        .map(|r| r.get::<_, Uuid>("owner_id"))
        .ok_or_else(|| ApiError::not_found(0x000F0001, "cluster not found"))?;
    let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(0x000F0002, "cluster access denied"));
    }

    // VEZHA-215: a favourite stored before the fix may hold a FULL command line (the page used
    // to save `cmdline || exe || name`), and the list is read by every member. Below
    // `FULL_COMMAND_LINE_MIN_ROLE` such a pattern is shown as its executable only.
    let full_command_lines = get_caller_cluster_role_db(client, cluster_id, &auth)
        .await?
        .is_some_and(|rank| rank <= cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE));

    let rows = client
        .query(
            "SELECT id, user_id, cluster_id, cmdline_pattern, display_name, \
                    created_at \
             FROM process_favorites WHERE cluster_id = $1 \
             ORDER BY created_at ASC",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to list favorites", e))?;

    let favorites = rows
        .iter()
        .map(|row| ProcessFavoriteResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            cmdline_pattern: favorite_pattern_for_reader(
                row.get::<_, String>("cmdline_pattern"),
                full_command_lines,
            ),
            display_name: row.get("display_name"),
            created_at: to_rfc3339(row.get("created_at")),
        })
        .collect();
    Ok(Json(favorites))
}

/// Whether a stored favourite pattern looks like a command line WITH arguments (VEZHA-215)
/// rather than a name or an executable: an absolute path followed by anything, or a later word
/// that is an option (`-x`, `--password=...`), an assignment (`KEY=value`), an address
/// (`user@host`) or a URL. A heuristic by design: a pattern is free text, and a secret passed as
/// a bare positional argument is not recognised (the reviewed cleanup of TESTING.md is for
/// those). Titles such as `nginx: master` carry no argument and are left alone: alert rules
/// are keyed by the pattern.
pub(crate) fn favorite_pattern_carries_arguments(pattern: &str) -> bool {
    let mut words = pattern.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    let rest: Vec<&str> = words.collect();
    if rest.is_empty() {
        return false;
    }
    first.starts_with('/')
        || rest.iter().any(|word| {
            word.starts_with('-')
                || word.contains('=')
                || word.contains('@')
                || word.contains("://")
        })
}

/// The pattern of a favourite as the reader of the list may see it (VEZHA-215): as stored for
/// Owner, Admin and platform admin (`full`), and for everyone below only its first word (the
/// executable) when it looks like a command line with arguments. Its id, name, owner and
/// date stay, so the entry can still be listed and deleted.
pub(crate) fn favorite_pattern_for_reader(pattern: String, full: bool) -> String {
    if full || !favorite_pattern_carries_arguments(&pattern) {
        return pattern;
    }
    pattern
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

pub(crate) async fn create_process_favorite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    Json(payload): Json<CreateProcessFavoriteRequest>,
) -> Result<(StatusCode, Json<ProcessFavoriteResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let owner_row = client
        .query_opt(
            "SELECT owner_id FROM clusters WHERE id = $1",
            &[&cluster_id],
        )
        .await
        .map_err(|e| db_error("failed to load cluster", e))?;
    if owner_row.is_none() {
        return Err(ApiError::not_found(0x000F0004, "cluster not found"));
    }
    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = get_caller_cluster_role_db(client, cluster_id, &auth).await?;
    if !caller_may_create_cluster_objects(caller_rank) {
        return Err(refuse_role(
            &auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(caller_rank),
            0x000F0005,
            "cluster access denied",
        ));
    }

    let existing = client
        .query_opt(
            "SELECT id FROM process_favorites \
             WHERE cluster_id = $1 AND cmdline_pattern = $2 LIMIT 1",
            &[&cluster_id, &payload.cmdline_pattern],
        )
        .await
        .map_err(|e| db_error("failed to check duplicate", e))?;
    if existing.is_some() {
        return Err(ApiError::conflict(0x000F0006, "duplicate cmdline pattern"));
    }

    // VEZHA-135: the SELECT above answers the sequential duplicate (and the one a database
    // without the unique index still gets, LIMIT 1 because such a database may hold the pair
    // several times and `query_opt` fails on a second row); the insert is the check for the
    // concurrent one: a request that lost the race inserts nothing (no conflict target: it
    // works with or without the index) and is refused with the same answer.
    let id = Uuid::new_v4();
    // VEZHA-106: the insert and its audit row are one statement; `written` is 1 only when the
    // row was inserted (a duplicate inserts nothing and writes no audit row).
    let inserted: i64 = client
        .query_one(
            CREATE_PROCESS_FAVORITE_SQL,
            &[
                &id,
                &auth.user_id,
                &cluster_id,
                &payload.cmdline_pattern,
                &payload.display_name,
                &extract_client_ip(&headers),
            ],
        )
        .await
        .map_err(|e| db_error("failed to create favorite", e))?
        .get("written");
    if inserted == 0 {
        return Err(ApiError::conflict(0x000F0006, "duplicate cmdline pattern"));
    }

    let row = client
        .query_one(
            "SELECT id, user_id, cluster_id, cmdline_pattern, display_name, \
                    created_at \
             FROM process_favorites WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load favorite", e))?;

    Ok((
        StatusCode::CREATED,
        Json(ProcessFavoriteResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            user_id: row.get::<_, Uuid>("user_id").to_string(),
            cluster_id: row.get::<_, Uuid>("cluster_id").to_string(),
            cmdline_pattern: row.get("cmdline_pattern"),
            display_name: row.get("display_name"),
            created_at: to_rfc3339(row.get("created_at")),
        }),
    ))
}

pub(crate) async fn delete_process_favorite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, favorite_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let favorite_id = parse_uuid(&favorite_id)?;

    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let meta = client
        .query_opt(
            "SELECT pf.user_id, pf.cluster_id \
             FROM process_favorites pf \
             WHERE pf.id = $1",
            &[&favorite_id],
        )
        .await
        .map_err(|e| db_error("failed to load favorite", e))?
        .ok_or_else(|| ApiError::not_found(0x000F0008, "favorite not found"))?;

    let fav_user_id: Uuid = meta.get("user_id");
    let fav_cluster: Uuid = meta.get("cluster_id");
    // VEZHA-121: a favourite of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, fav_cluster, || {
        ApiError::not_found(0x000F0008, "favorite not found")
    })?;
    // VEZHA-125: the one ownership rule of rules, groups and favorites
    require_may_modify_cluster_object_db(client, fav_cluster, fav_user_id, &auth, || {
        ApiError::forbidden(codes::ERR_FAVORITE_DELETE_DENIED, "favorite delete denied")
    })
    .await?;

    // VEZHA-106: the delete and its audit row are one statement
    client
        .execute(
            DELETE_PROCESS_FAVORITE_SQL,
            &[&favorite_id, &auth.user_id, &extract_client_ip(&headers)],
        )
        .await
        .map_err(|e| db_error("failed to delete favorite", e))?;
    Ok(StatusCode::NO_CONTENT)
}
