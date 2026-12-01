// VEZHA-37: process favorites (slice H8).
// VEZHA-35 PG1: the persistence of the favourites left this file: the handlers call the `ProcessFavorites` port
// (`state.ports.favorites`, implemented by the Postgres adapter) and hold no SQL. What stays here is the HTTP side: the
// authentication, the cluster access and role gates (their statements move with the clusters slice), the request and response
// shapes and the status codes. The audit row of a create and of a delete is written by the repository in the same transaction
// as the write (VEZHA-106), not by a second call from here.
// VEZHA-35 PG2a: the owner of the cluster the list and the create routes ask for first is read through the clusters port (`state.ports.clusters`,
// `ClusterDirectory::owner`), no longer through the favourites port; a failure of either port is answered by `repo_api_error`:
// no connection, a lock that could not be taken and a unit the database asks to run again are the 503 with `Retry-After`.

use crate::*;
use vezha_application::{CreateOutcome, NewProcessFavorite, ProcessFavorite};
use vezha_domain::access::cluster_role_rank;

/// The wire shape of a stored favourite (the same in the create answer and in the list; `cmdline_pattern` is what the caller
/// may see of it, see [`favorite_pattern_for_reader`]).
fn favorite_response(
    favorite: ProcessFavorite,
    cmdline_pattern: String,
) -> ProcessFavoriteResponse {
    ProcessFavoriteResponse {
        id: favorite.id.to_string(),
        user_id: favorite.user_id.to_string(),
        cluster_id: favorite.cluster_id.to_string(),
        cmdline_pattern,
        display_name: favorite.display_name,
        created_at: to_rfc3339(favorite.created_at),
    }
}

// ── TASK-029-D: Process favorites CRUD ──────────────────────────

pub(crate) async fn list_process_favorites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ProcessFavoriteResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;

    let favorites = &state.ports.favorites;
    let owner_id = state
        .ports
        .clusters
        .owner(cluster_id)
        .await
        .map_err(|e| repo_api_error("failed to load cluster", e))?
        .ok_or_else(|| ApiError::not_found(0x000F0001, "cluster not found"))?;

    // the access gates still read through the in-tree pool (they move with the clusters slice); the connection is given
    // back before the repository is called, so a request never holds one of each
    let full_command_lines = {
        let pool = &state.business_db;
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        let has_access = has_cluster_access_db(client, cluster_id, owner_id, &auth).await?;
        if !has_access {
            return Err(ApiError::forbidden(0x000F0002, "cluster access denied"));
        }
        // VEZHA-215: a favourite stored before the fix may hold a FULL command line (the page used
        // to save `cmdline || exe || name`), and the list is read by every member. Below
        // `FULL_COMMAND_LINE_MIN_ROLE` such a pattern is shown as its executable only.
        get_caller_cluster_role_db(client, cluster_id, &auth)
            .await?
            .is_some_and(|rank| rank <= cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE))
    };

    let listed = favorites
        .list(cluster_id)
        .await
        .map_err(|e| repo_api_error("failed to list favorites", e))?;

    let favorites = listed
        .into_iter()
        .map(|favorite| {
            let pattern =
                favorite_pattern_for_reader(favorite.cmdline_pattern.clone(), full_command_lines);
            favorite_response(favorite, pattern)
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

    let favorites = &state.ports.favorites;
    if state
        .ports
        .clusters
        .owner(cluster_id)
        .await
        .map_err(|e| repo_api_error("failed to load cluster", e))?
        .is_none()
    {
        return Err(ApiError::not_found(0x000F0004, "cluster not found"));
    }
    // VEZHA-105: creating needs Manager or higher; an outsider and a Viewer get the one answer
    let caller_rank = {
        let pool = &state.business_db;
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        get_caller_cluster_role_db(client, cluster_id, &auth).await?
    };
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

    // VEZHA-135 / VEZHA-106: the repository checks the duplicate (the sequential one, and the one a database without the unique
    // index still gets), inserts with `ON CONFLICT DO NOTHING` (the check for the concurrent one: a request that lost the race
    // inserts nothing and is refused with the same answer) and writes the audit row of the create in the same transaction; a
    // duplicate writes neither a row nor an audit row.
    let new = NewProcessFavorite {
        id: Uuid::new_v4(),
        user_id: auth.user_id,
        cluster_id,
        cmdline_pattern: payload.cmdline_pattern,
        display_name: payload.display_name,
    };
    match favorites
        .create(new, extract_client_ip(&headers).as_deref())
        .await
        .map_err(|e| repo_api_error("failed to create favorite", e))?
    {
        CreateOutcome::Duplicate => {
            Err(ApiError::conflict(0x000F0006, "duplicate cmdline pattern"))
        }
        CreateOutcome::Created(favorite) => {
            let pattern = favorite.cmdline_pattern.clone();
            Ok((
                StatusCode::CREATED,
                Json(favorite_response(favorite, pattern)),
            ))
        }
    }
}

pub(crate) async fn delete_process_favorite(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((path_cluster, favorite_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let favorite_id = parse_uuid(&favorite_id)?;

    let favorites = &state.ports.favorites;
    let meta = favorites
        .ownership(favorite_id)
        .await
        .map_err(|e| repo_api_error("failed to load favorite", e))?
        .ok_or_else(|| ApiError::not_found(0x000F0008, "favorite not found"))?;

    let fav_user_id = meta.user_id;
    let fav_cluster = meta.cluster_id;
    // VEZHA-121: a favourite of another cluster is an unknown id of this one
    require_object_in_path_cluster(&path_cluster, fav_cluster, || {
        ApiError::not_found(0x000F0008, "favorite not found")
    })?;
    {
        // VEZHA-125: the one ownership rule of rules, groups and favorites
        let pool = &state.business_db;
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        require_may_modify_cluster_object_db(client, fav_cluster, fav_user_id, &auth, || {
            ApiError::forbidden(codes::ERR_FAVORITE_DELETE_DENIED, "favorite delete denied")
        })
        .await?;
    }

    // VEZHA-106: the delete and its audit row are one transaction; a delete that finds nothing (a parallel delete got there
    // first) is the same 204 and writes no audit row
    favorites
        .delete(
            favorite_id,
            auth.user_id,
            extract_client_ip(&headers).as_deref(),
        )
        .await
        .map_err(|e| repo_api_error("failed to delete favorite", e))?;
    Ok(StatusCode::NO_CONTENT)
}
