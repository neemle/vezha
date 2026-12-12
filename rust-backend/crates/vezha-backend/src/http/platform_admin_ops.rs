// VEZHA-37: the platform-admin operations: geo-blocks, customers, vacuum (slice H7).

use crate::*;
use vezha_domain::entities::{GeoBlock, GlobalGeoBlock};
use vezha_domain::licensing::is_valid_license_level;
use vezha_domain::validation::{
    is_valid_geo_level, is_valid_global_block_type, is_valid_ip_policy,
};

// ── Admin Server Actions ─────────────────────────────────

pub(crate) async fn admin_block_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    set_server_platform_paused(&state, &headers, &auth, server_id, true).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn admin_unblock_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    set_server_platform_paused(&state, &headers, &auth, server_id, false).await?;
    Ok(StatusCode::NO_CONTENT)
}

// The audit rows of the server-scoped writes of a platform admin (VEZHA-82, slice A): block,
// unblock, the IP-stick mode, the licence issue and the licence assignment of a platform
// admin. The shape is that of the alert writes (VEZHA-106): ONE statement in which the write
// is a data-modifying CTE and the `audit_log` row reads FROM its `RETURNING`, so the row exists
// if and only if the write changed a row (nothing for a refusal, a 404, an unknown id, a
// failed write), and exactly one per write, atomically, with no `BEGIN` on the shared
// connection. A failing audit insert fails the statement: the caller gets the 500 of the write
// and nothing was written. The row is `resource_type` "Server", `resource_id` the server, under
// the cluster STORED on the server's row (never a path's), the admin as the actor, the client
// address, and metadata of ids and fixed values only (never a caller's text, never a secret).
// Actions: `ServerBlock`, `ServerUnblock`, `ServerIpStickModeSet`, `LicenseIssue`,
// `LicenseAssign` (and `ServerMetricsClear`, VEZHA-90, which is written by `audit_server_write`).
// The platform-level writes that have no cluster (customer block / unblock / delete, create
// licence, role change) are not audited: `audit_log.cluster_id` is NOT NULL (TESTING.md).

/// `$1` server, `$2` the new `platform_paused`, `$3` the actor, `$4` the client address.
pub(crate) const SET_SERVER_PLATFORM_PAUSED_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET platform_paused = $2::boolean WHERE id = $1::uuid \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $3::uuid, \
         CASE WHEN $2::boolean THEN 'ServerBlock' ELSE 'ServerUnblock' END, \
         'Server', upd.id, '{}'::jsonb, $4::text \
  FROM upd \
  RETURNING id \
) \
SELECT id FROM upd";

/// `$1` server, `$2` the new `ip_stick_mode`, `$3` the actor, `$4` the client address.
pub(crate) const SET_SERVER_IP_STICK_MODE_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET ip_stick_mode = $2::boolean WHERE id = $1::uuid \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
  SELECT gen_random_uuid(), upd.cluster_id, $3::uuid, 'ServerIpStickModeSet', \
         'Server', upd.id, jsonb_build_object('enabled', $2::boolean), $4::text \
  FROM upd \
  RETURNING id \
) \
SELECT id FROM upd";

pub(crate) async fn set_server_platform_paused(
    state: &AppState,
    headers: &HeaderMap,
    auth: &AuthContext,
    server_id: Uuid,
    paused: bool,
) -> Result<(), ApiError> {
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let ip = extract_client_ip(headers);
    let row = client
        .query_opt(
            SET_SERVER_PLATFORM_PAUSED_SQL,
            &[&server_id, &paused, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to update server", e))?;
    if row.is_none() {
        return Err(ApiError::not_found(0x00080003, "server not found"));
    }
    Ok(())
}

pub(crate) async fn admin_set_ip_stick_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Json(payload): Json<IpStickModeRequest>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let ip = extract_client_ip(&headers);
    let row = client
        .query_opt(
            SET_SERVER_IP_STICK_MODE_SQL,
            &[&server_id, &payload.enabled, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to set ip stick mode", e))?;
    if row.is_none() {
        return Err(ApiError::not_found(0x00080005, "server not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn cancel_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
    Json(payload): Json<CancelLicenseRequest>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 400 "cancel requires
    // database mode" of VEZHA-95)
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    let reason = payload
        .reason
        .unwrap_or_else(|| "Cancelled by admin".to_string());
    let comment = payload.comment;

    // A NUL byte in the reason or the comment is refused by Postgres when the UPDATE is bound,
    // before its WHERE decides anything, so on this one input the statement below would answer
    // 500 for an unknown, a deleted and an already cancelled licence alike. The code before
    // VEZHA-98 read the licence first and answered 404 / 409 for those; it is kept for them (a
    // licence that is still to be cancelled stays the 500 it always was, nothing is written).
    // Plain input never takes this branch, and it writes nothing, so it opens no race.
    if reason.contains('\0') || comment.as_deref().is_some_and(|c| c.contains('\0')) {
        let existing = client
            .query_opt(
                "SELECT cancelled_at FROM licenses WHERE id = $1 AND deleted_at IS NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?
            .ok_or_else(|| ApiError::not_found(0x00080008, "license not found"))?;
        let already: Option<Timestamp> = existing.try_get("cancelled_at").ok().flatten();
        if already.is_some() {
            return Err(ApiError::conflict(0x00080009, "license already cancelled"));
        }
    }

    // VEZHA-33 D3 (the S1 licence protocol, QA N9): the cancel and the release of the licence's
    // assignments are ONE transaction under the licence's advisory lock (`lock_license`), the lock
    // the attach takes (`lock_server_licenses`): an attach that is running either committed before
    // this one starts, so its assignment is released below, or starts after the commit and judges
    // the cancelled licence. A failing second statement leaves the licence NOT cancelled.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license cancel", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the cancel", e))?;

    // One conditional statement (VEZHA-98): the guard `cancelled_at IS NULL` is part of the
    // UPDATE itself, so there is no gap between a read and the write in which a second cancel
    // could pass the same check. A concurrent cancel waits on the row lock, re-evaluates the
    // WHERE against the row the first one committed, matches nothing and answers 409: the time
    // and the reason of the FIRST cancellation are never overwritten.
    let cancelled = tx
        .query_opt(
            concat!(
                "UPDATE licenses \
                 SET cancelled_at = NOW(), \
                     cancel_reason = $2, \
                     cancel_comment = $3, \
                     is_active = false \
                 WHERE id = $1 \
                   AND deleted_at IS NULL \
                   AND cancelled_at IS NULL \
                 RETURNING *, ",
                license_is_active_today!()
            ),
            &[&license_id, &reason, &comment],
        )
        .await
        .map_err(|e| db_error("failed to cancel license", e))?;

    let Some(row) = cancelled else {
        // Nothing was written. Tell an unknown (or deleted) licence from one that is already
        // cancelled; a licence is never un-cancelled, so a row that is still there was cancelled.
        let known = tx
            .query_opt(
                "SELECT 1 FROM licenses WHERE id = $1 AND deleted_at IS NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?;
        // nothing was written: the transaction ends at once and the connection goes back
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license cancel", e))?;
        if known.is_none() {
            return Err(ApiError::not_found(0x00080008, "license not found"));
        }
        return Err(ApiError::conflict(0x00080009, "license already cancelled"));
    };

    tx.execute(
        "UPDATE server_license_assignments \
         SET deactivated_at = CURRENT_DATE \
         WHERE license_id = $1 \
           AND deactivated_at IS NULL",
        &[&license_id],
    )
    .await
    .map_err(|e| db_error("failed to deactivate assignments", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license cancel", e))?;

    Ok(Json(license_response_from_row(&row)))
}

pub(crate) async fn create_geo_block_by_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateGeoBlockRequest>,
) -> Result<(StatusCode, Json<GeoBlockResponse>), ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&payload.user_id)?;

    if !is_valid_geo_level(&payload.level) {
        return Err(ApiError::bad_request(0x0008000C, "invalid geo block level"));
    }
    validate_geo_code(&payload.level, &payload.code)?;

    // VEZHA-35 PG2c-3: the existence of the user is read through the access port (the directory pool, one checkout) BEFORE the
    // connection of the in-tree pool is taken, so that none is held while the directory pool is asked
    let user_exists =
        account_standing_of(&state, &user_id, "failed to check geo block user").await?;
    if !user_exists.exists() {
        return Err(ApiError::bad_request(
            0x0008000D,
            "user for geo block was not found",
        ));
    }
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;

    ensure_legacy_user_row(client, user_id).await?;
    let block = GeoBlock {
        id: Uuid::new_v4(),
        customer_id: user_id,
        level: payload.level,
        code: payload.code,
        created_at: datetime::now(),
    };

    // VEZHA-92 (the VEZHA-135 shape): the SELECT answers the sequential duplicate, also in a
    // database whose unique index could not be created (LIMIT 1: such a database may hold the
    // pair several times); the insert is the check for the concurrent one: a request that
    // lost the race inserts nothing (no conflict target: it works with or without the
    // index) and is refused with the same 409. The user vanishing between the check above
    // and the insert (foreign key, 23503) is the same 400 as the check.
    let existing = client
        .query_opt(
            "SELECT id FROM geo_blocks \
             WHERE customer_id = $1 AND level = $2 AND code = $3 LIMIT 1",
            &[&block.customer_id, &block.level, &block.code],
        )
        .await
        .map_err(|err| db_error("failed to check duplicate geo block", err))?;
    if existing.is_some() {
        return Err(geo_block_exists());
    }
    let inserted = client
        .execute(
            "INSERT INTO geo_blocks (id, customer_id, level, code, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT DO NOTHING",
            &[
                &block.id,
                &block.customer_id,
                &block.level,
                &block.code,
                &block.created_at,
            ],
        )
        .await
        .map_err(|err| {
            if is_foreign_key_violation(&err) {
                return ApiError::bad_request(0x0008000D, "user for geo block was not found");
            }
            db_error("failed to create geo block", err)
        })?;
    if inserted == 0 {
        return Err(geo_block_exists());
    }

    let response = geo_block_to_response(&block);
    Ok((StatusCode::CREATED, Json(response)))
}

pub(crate) async fn delete_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(geo_block_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let geo_block_id = parse_uuid(&geo_block_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let removed = client
        .execute("DELETE FROM geo_blocks WHERE id = $1", &[&geo_block_id])
        .await
        .map_err(|err| db_error("failed to delete geo block", err))?;
    if removed == 0 {
        return Err(ApiError::not_found(0x0008000F, "geo block not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn create_global_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateGlobalGeoBlockRequest>,
) -> Result<(StatusCode, Json<GlobalGeoBlockResponse>), ApiError> {
    let _ = require_admin(&headers, &state).await?;

    if !is_valid_geo_level(&payload.level) {
        return Err(ApiError::bad_request(0x00080011, "invalid geo block level"));
    }
    if !is_valid_global_block_type(&payload.block_type) {
        return Err(ApiError::bad_request(0x00080012, "invalid block type"));
    }
    validate_geo_code(&payload.level, &payload.code)?;

    let block = GlobalGeoBlock {
        id: Uuid::new_v4(),
        level: payload.level,
        code: payload.code,
        block_type: payload.block_type,
        created_at: datetime::now(),
    };

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    client
        .execute(
            "INSERT INTO global_geo_blocks \
             (id, level, code, block_type, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &block.id,
                &block.level,
                &block.code,
                &block.block_type,
                &block.created_at,
            ],
        )
        .await
        .map_err(|e| geo_block_insert_error("failed to create global geo block", e))?;

    let resp = global_geo_block_to_response(&block);
    Ok((StatusCode::CREATED, Json(resp)))
}

pub(crate) async fn delete_global_geo_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let id = parse_uuid(&id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let removed = client
        .execute("DELETE FROM global_geo_blocks WHERE id = $1", &[&id])
        .await
        .map_err(|e| db_error("failed to delete global geo block", e))?;
    if removed == 0 {
        return Err(ApiError::not_found(
            0x00080013,
            "global geo block not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The four user PUTs (license, pause, ip-policy, role; VEZHA-87) share one shape: ONE UPDATE that
/// skips a deleted account (`AND deleted_at IS NULL`, so a deleted or unknown id is the route's own
/// 404 and nothing is written) and RETURNS the whole row with `blocked_at` / `deleted_at`. The
/// answer is built from that row, so a blocked account shows its real `blockedAt`. The row lock the
/// UPDATE takes makes a block or a delete that commits first visible to it. Nothing is written
/// anywhere else: the in-memory user entry these PUTs used to refresh (a blind insert whose
/// out-of-order writes were an owner note of the VEZHA-87 TL review) is gone with the Store's user
/// maps (VEZHA-33 F1), and the peer-admin guard `target_is_platform_admin` reads the row.
pub(crate) async fn update_user_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateLicenseRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_license_level(&payload.license_level) {
        return Err(ApiError::bad_request(0x00080015, "invalid license level"));
    }

    let license_expires_at = parse_optional_datetime(payload.license_expires_at.as_deref())?;
    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET license_level = $2, license_expires_at = $3 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.license_level, &license_expires_at],
        )
        .await
        .map_err(|err| db_error("failed to update user license", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00080016, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);

    Ok(Json(admin_user_to_response(&user)))
}

pub(crate) async fn update_user_pause(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdatePauseRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET platform_paused = $2 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.paused],
        )
        .await
        .map_err(|err| db_error("failed to update user pause state", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x00080018, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);

    Ok(Json(admin_user_to_response(&user)))
}

pub(crate) async fn update_user_ip_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateIpPolicyRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if !is_valid_ip_policy(&payload.ip_mismatch_policy) {
        return Err(ApiError::bad_request(
            0x0008001A,
            "invalid ip mismatch policy",
        ));
    }

    let pool = &state.business_db;
    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let row = client
        .query_opt(
            "UPDATE app_users \
             SET ip_mismatch_policy = $2 \
             WHERE id = $1 AND deleted_at IS NULL \
             RETURNING id, email, password, name, is_admin, created_at, license_level, \
                       license_expires_at, platform_paused, ip_mismatch_policy, \
                       blocked_at, deleted_at",
            &[&user_id, &payload.ip_mismatch_policy],
        )
        .await
        .map_err(|err| db_error("failed to update user IP policy", err))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(0x0008001B, "user not found"));
    };
    let user = user_from_row(&row);
    ensure_legacy_user_row(client, user_id).await?;
    drop(_pool_guard);

    Ok(Json(admin_user_to_response(&user)))
}

/// Serialises the role changes of this process (VEZHA-84). The peer-admin check, the identity
/// provider calls and the store are separate steps; without it a role change that began on a
/// user who was not yet an admin could remove the role of a peer another admin granted in
/// between. (Role changes made in Keycloak itself are outside any lock of ours.)
pub(crate) static ROLE_CHANGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `PUT /api/platform-admin/users/{id}/role` (VEZHA-84, an orchestrator default pending the
/// owner's veto; TESTING.md "The platform-admin role is driven in Keycloak"). The role is owned
/// by the identity provider: the platform-admin claim of the user's token overwrites the stored
/// flag at every request. So the change is made in Keycloak (the realm role
/// [`PLATFORM_ADMIN_REALM_ROLE`] is granted or removed) and only after that succeeded is the
/// flag stored; a Keycloak failure answers the identity-provider failure and stores nothing.
/// The refusals come first and make no Keycloak call: yourself demoted (400), another platform
/// admin (403, VEZHA-88), an unknown user (404).
pub(crate) async fn update_user_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(payload): Json<UpdateUserRoleRequest>,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let user_id = parse_uuid(&user_id)?;

    if auth.user_id == user_id && !payload.is_platform_admin {
        return Err(ApiError::bad_request(0x0008001D, "cannot demote yourself"));
    }
    // VEZHA-84: from here the change is a task of its own. The Keycloak call and the store are
    // two steps with the identity provider ahead after the first; a client that disconnects in
    // between drops THIS future, and a handler that ran inline would never store the flag the
    // identity provider already holds. The task runs to its end whatever happens to the request.
    let state = Arc::clone(&state);
    let admin_id = auth.user_id;
    let make_admin = payload.is_platform_admin;
    tokio::spawn(async move { change_user_role(&state, admin_id, user_id, make_admin).await })
        .await
        .map_err(|e| {
            error!("the role change task ended abnormally: {e}");
            ApiError::internal(
                codes::ERR_ROLE_CHANGE_TASK_FAILED,
                "failed to update user role",
            )
        })?
}

/// The locked part of [`update_user_role`] (VEZHA-84, VEZHA-88): the peer-admin guard, the read
/// of the user, Keycloak FIRST, then the store. It runs as a spawned task, so it completes even
/// when the request that started it is dropped. LOCK ORDER (VEZHA-88): `ROLE_CHANGE_LOCK` is the
/// innermost lock; block and delete of a customer take the per-customer lock first and this one
/// second (see `customer_action`), the role change takes this one only: no cycle.
pub(crate) async fn change_user_role(
    state: &AppState,
    admin_id: Uuid,
    user_id: Uuid,
    make_admin: bool,
) -> Result<Json<AdminUserResponse>, ApiError> {
    let _serial = ROLE_CHANGE_LOCK.lock().await;
    // VEZHA-88: another platform admin's role is not changed from here, either way.
    if admin_id != user_id {
        refuse_if_target_is_platform_admin(state, user_id).await?;
    }

    // The user must exist before the identity provider is asked anything. The connection is
    // given back before the Keycloak calls (VEZHA-97).
    // (PG2c-3: through the access port, on the directory pool: no in-tree connection is taken for the read)
    let pool = &state.business_db;
    let found = account_standing_of(state, &user_id, "failed to read user for role change").await?;
    if !found.is_live() {
        return Err(ApiError::not_found(
            codes::ERR_ROLE_CHANGE_USER_NOT_FOUND,
            "user not found",
        ));
    }

    // The role is changed in Keycloak FIRST; nothing is stored unless that succeeded.
    let admin_token = get_keycloak_admin_token(&state.ports).await?;
    keycloak_set_platform_admin_role(&state.ports, &admin_token, &user_id.to_string(), make_admin)
        .await?;

    // (VEZHA-35 PG2c-3: the connection is held for the one statement, in a block of its own: the peer-admin guard below asks the
    // directory pool and must not be asked with an in-tree connection in hand)
    let row = {
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &*_pool_guard;
        // The statement itself leaves another admin's row alone (the check above and the
        // write are two steps; a promotion between them must not be undone here).
        client
            .query_opt(
                "UPDATE app_users SET is_admin = $2 \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND (is_admin = FALSE OR id = $3) \
                 RETURNING id, email, password, name, is_admin, \
                           created_at, license_level, \
                           license_expires_at, platform_paused, \
                           ip_mismatch_policy, blocked_at, deleted_at",
                &[&user_id, &make_admin, &admin_id],
            )
            .await
            .map_err(|e| db_error("failed to update user role", e))?
    };
    let Some(row) = row else {
        refuse_if_target_is_platform_admin(state, user_id).await?;
        return Err(ApiError::not_found(
            codes::ERR_ROLE_CHANGE_USER_NOT_FOUND,
            "user not found",
        ));
    };
    let user = user_from_row(&row);
    Ok(Json(admin_user_to_response(&user)))
}

/// The one answer of the platform-admin peer guard (VEZHA-88): block, delete and role change
/// of ANOTHER platform admin are refused with 403 `0x00080042` and this text, and nothing
/// changes. (The code stays a literal at the call: `role_refusal_log_tests` scans for it.)
pub(crate) const PEER_ADMIN_REFUSED_TEXT: &str =
    "cannot block, delete or change the role of another platform admin";

/// Whether `target` is a platform admin: the STORED flag (`app_users.is_admin`, which the
/// token's verified admin claim syncs at the target's own requests), read now. A target that
/// does not exist is not an admin (the handler answers its own 404). A database that cannot
/// answer is an error, never "not an admin" (fail closed), and so is no database at all (503
/// `0x00090001`). VEZHA-33 F1: there is no in-memory copy to ask after the database said "not an
/// admin", so a user demoted out of band is not an admin here either.
pub(crate) async fn target_is_platform_admin(
    state: &AppState,
    target: Uuid,
) -> Result<bool, ApiError> {
    let standing = account_standing_of(state, &target, "failed to read user role").await?;
    Ok(standing.is_live() && standing.is_admin)
}

/// The standing of the account `user` as the access port reads it (VEZHA-35 PG2c-3: the read `owner_standing::read_user` made on a
/// connection of the in-tree pool, now on the directory pool, one checkout), for the platform admin's routes that ask it about a TARGET
/// user: the existence check of a geo block, the role change, and the peer-admin guard of block, unblock and delete. No account is
/// `Missing` (the caller's rule says what that means: the 400 / 404 of the route). A read that FAILS is the failure of the request
/// ([`repo_read_api_error`]: the pool's 503 `0x00090001` with its `Retry-After` for a refused checkout, a lock, a unit to retry and a
/// connection cut under the read; the fixed 500 `0x00FF0002` with the route's own `message` for any other), never "not an admin" and
/// never "no such user": the peer-admin guard fails CLOSED.
pub(crate) async fn account_standing_of(
    state: &AppState,
    user: &Uuid,
    message: &'static str,
) -> Result<vezha_domain::access::OwnerStanding, ApiError> {
    use vezha_domain::access::{OwnerStanding, OwnerState};
    state
        .ports
        .cluster_access
        .account_standing(*user)
        .await
        .map_err(|err| repo_read_api_error(message, err))
        .map(|found| {
            found.unwrap_or(OwnerStanding {
                state: OwnerState::Missing,
                is_admin: false,
            })
        })
}

/// `403 0x00080042` when `target` is a platform admin (see
/// `target_is_platform_admin`). Callers apply it to another user only: the self-actions keep
/// their own answers.
pub(crate) async fn refuse_if_target_is_platform_admin(
    state: &AppState,
    target: Uuid,
) -> Result<(), ApiError> {
    if target_is_platform_admin(state, target).await? {
        return Err(ApiError::forbidden(
            codes::ERR_PEER_PLATFORM_ADMIN,
            PEER_ADMIN_REFUSED_TEXT,
        ));
    }
    Ok(())
}

/// One in-process lock per customer the platform-admin block / unblock / delete act on
/// (VEZHA-80, the pattern of `ROLE_CHANGE_LOCK`): those handlers ask the identity provider
/// first and write the row after, so two calls on one customer must not interleave between the
/// two steps. A lock is dropped from the map when its last user lets go.
pub(crate) static CUSTOMER_ACTION_LOCKS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::OnceLock::new();

/// Holds the lock of one customer (see `CUSTOMER_ACTION_LOCKS`) until dropped.
pub(crate) struct CustomerActionGuard {
    pub(crate) customer_id: Uuid,
    pub(crate) lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for CustomerActionGuard {
    fn drop(&mut self) {
        let locks = CUSTOMER_ACTION_LOCKS.get_or_init(Default::default);
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        // the map's share, this guard's `lock` and the one inside `held`: nobody else holds or
        // waits for it, so the entry can go
        if Arc::strong_count(&self.lock) <= 3 {
            map.remove(&self.customer_id);
        }
        drop(map);
        self.held = None;
    }
}

pub(crate) async fn lock_customer_action(customer_id: Uuid) -> CustomerActionGuard {
    let lock = {
        let locks = CUSTOMER_ACTION_LOCKS.get_or_init(Default::default);
        let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(customer_id).or_default().clone()
    };
    let held = lock.clone().lock_owned().await;
    CustomerActionGuard {
        customer_id,
        lock,
        held: Some(held),
    }
}

/// Whether the customer is there to act on (not deleted; with `customers_only` also not a
/// platform admin). A plain read: the write comes after the identity provider answered. The
/// connection is given back at once, before any Keycloak call (VEZHA-97).
pub(crate) async fn customer_is_actionable(
    state: &AppState,
    customer_id: Uuid,
    customers_only: bool,
    what: &'static str,
) -> Result<bool, ApiError> {
    let standing = account_standing_of(state, &customer_id, what).await?;
    Ok(standing.is_live() && !(customers_only && standing.is_admin))
}

/// What a platform admin does to a customer (VEZHA-80): one skeleton, [`customer_action`], and
/// three thin routes. What differs between the actions is here (the fixed answers, whether
/// another platform admin and yourself are refused) or at its one use inside the skeleton (the
/// Keycloak call and the one UPDATE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CustomerAction {
    Block,
    Unblock,
    Delete,
}

/// The fixed answers of one [`CustomerAction`]. The codes are the family `0x0008002x`, one trio
/// per action (the pairs are pinned by the HTTP tests).
pub(crate) struct CustomerActionTexts {
    /// 400 when the admin acts on themselves; `None` for unblock (nothing to refuse).
    pub(crate) self_refusal: Option<(u64, &'static str)>,
    /// 404 `customer not found`, at both places that answer it.
    pub(crate) not_found_code: u64,
    /// The fixed 500 text of the read before Keycloak and of the UPDATE after it.
    pub(crate) read_failed: &'static str,
    pub(crate) write_failed: &'static str,
}

impl CustomerAction {
    pub(crate) fn texts(self) -> CustomerActionTexts {
        match self {
            CustomerAction::Block => CustomerActionTexts {
                self_refusal: Some((0x00080020, "cannot block yourself")),
                not_found_code: codes::ERR_BLOCK_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for block",
                write_failed: "failed to block customer",
            },
            CustomerAction::Unblock => CustomerActionTexts {
                self_refusal: None,
                not_found_code: codes::ERR_UNBLOCK_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for unblock",
                write_failed: "failed to unblock customer",
            },
            CustomerAction::Delete => CustomerActionTexts {
                self_refusal: Some((0x00080025, "cannot delete yourself")),
                not_found_code: codes::ERR_DELETE_CUSTOMER_NOT_FOUND,
                read_failed: "failed to read customer for delete",
                write_failed: "failed to delete customer",
            },
        }
    }

    /// Block and delete act on customers only: another platform admin is refused (403
    /// `0x00080042`, VEZHA-88), the read and the UPDATE skip admins. Unblock acts on any user
    /// that is not deleted and asks neither.
    pub(crate) fn guards_admins(self) -> bool {
        self != CustomerAction::Unblock
    }
}

/// Block a customer (VEZHA-80, an orchestrator default pending the owner's veto; TESTING.md
/// "Customer block / unblock / delete ask Keycloak first"): the user is disabled in Keycloak
/// FIRST, so token exchange is rejected, and only after that succeeded is
/// `app_users.blocked_at` set. A Keycloak failure answers the identity-provider failure and
/// leaves the row alone, so a retry works. The refusals (yourself 400, another platform admin
/// 403, an unknown or deleted customer 404) come first and make no Keycloak call. Idempotent: an
/// already blocked customer keeps the time of the FIRST block (VEZHA-89). The keeping is done by
/// the one statement (`COALESCE(blocked_at, NOW())`), not by a read before it: the row lock the
/// UPDATE takes makes a second block, concurrent or not, see the value the first one wrote.
/// Unblock clears the column, so the next block starts a new time.
pub(crate) async fn admin_block_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Block).await
}

/// Unblock a customer: re-enables the user in Keycloak FIRST and clears
/// `app_users.blocked_at` only after that succeeded (VEZHA-80, as in `admin_block_customer`).
pub(crate) async fn admin_unblock_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Unblock).await
}

/// Soft-delete a customer: deletes the user in Keycloak FIRST and sets
/// `app_users.deleted_at = NOW()` only after that succeeded (VEZHA-80, as in
/// `admin_block_customer`), so a failed delete leaves the row as it was and can be retried
/// until it completes. The row is preserved to keep foreign-key-linked data (clusters,
/// servers, audit logs) intact. `deleted_at IS NOT NULL` is used everywhere to exclude the
/// user from listings.
pub(crate) async fn admin_delete_customer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(customer_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    customer_action(&state, &headers, &customer_id, CustomerAction::Delete).await
}

/// The skeleton of block, unblock and delete (VEZHA-80): admin, id, the refusals, the
/// per-customer lock, the read, Keycloak FIRST, then the one UPDATE; the order is pinned by the
/// plain-tier source scans and the DB tests.
pub(crate) async fn customer_action(
    state: &AppState,
    headers: &HeaderMap,
    customer_id: &str,
    action: CustomerAction,
) -> Result<StatusCode, ApiError> {
    let texts = action.texts();
    let guards_admins = action.guards_admins();
    let auth = require_admin(headers, state).await?;
    let customer_id = parse_uuid(customer_id)?;

    match texts.self_refusal {
        Some((code, text)) if auth.user_id == customer_id => {
            return Err(ApiError::bad_request(code, text));
        }
        _ => {}
    }
    let pool = &state.business_db;
    let _serial = lock_customer_action(customer_id).await;
    // VEZHA-88 (race): block and delete are refused for a platform admin, and Keycloak is asked
    // before the row is written. A promotion through the role API (which holds ROLE_CHANGE_LOCK
    // across its own Keycloak call and its write) must not land between the guard and the end of
    // this action, or Keycloak would disable / delete an account the database already treats as
    // an admin and nothing could compensate. So these two actions hold the role lock for the
    // whole of it. LOCK ORDER: the per-customer lock first, ROLE_CHANGE_LOCK second; the role
    // change takes the second only, so there is no cycle. Unblock needs neither the guard nor
    // the lock.
    let _role_serial = if guards_admins {
        Some(ROLE_CHANGE_LOCK.lock().await)
    } else {
        None
    };
    if guards_admins {
        refuse_if_target_is_platform_admin(state, customer_id).await?;
    }
    if !customer_is_actionable(state, customer_id, guards_admins, texts.read_failed).await? {
        // absent, or (block, delete) promoted since the check above
        if guards_admins {
            refuse_if_target_is_platform_admin(state, customer_id).await?;
        }
        return Err(ApiError::not_found(
            texts.not_found_code,
            "customer not found",
        ));
    }

    // Keycloak FIRST: a failure here changes nothing in the database.
    let admin_token = get_keycloak_admin_token(&state.ports).await?;
    let keycloak_id = customer_id.to_string();
    match action {
        CustomerAction::Block => {
            keycloak_set_user_enabled(&state.ports, &admin_token, &keycloak_id, false).await?
        }
        CustomerAction::Unblock => {
            keycloak_set_user_enabled(&state.ports, &admin_token, &keycloak_id, true).await?
        }
        CustomerAction::Delete => {
            keycloak_delete_user(&state.ports, &admin_token, &keycloak_id).await?
        }
    }

    // The statement skips admins for block and delete: the one promotion outside the role lock is
    // the token sync of the target's own request (the stored flag follows its admin claim).
    let sql = match action {
        CustomerAction::Block => {
            "UPDATE app_users SET blocked_at = COALESCE(blocked_at, NOW()) \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND is_admin = FALSE \
                 RETURNING id"
        }
        CustomerAction::Unblock => {
            "UPDATE app_users SET blocked_at = NULL \
                 WHERE id = $1 AND deleted_at IS NULL \
                 RETURNING id"
        }
        CustomerAction::Delete => {
            "UPDATE app_users SET deleted_at = NOW() \
                 WHERE id = $1 AND deleted_at IS NULL \
                   AND is_admin = FALSE \
                 RETURNING id"
        }
    };
    // The connection is held for the one statement only (VEZHA-97).
    let row = {
        let conn = pool.get().await?;
        let client: &tokio_postgres::Client = &conn;
        client
            .query_opt(sql, &[&customer_id])
            .await
            .map_err(|e| db_error(texts.write_failed, e))?
    };
    if row.is_none() {
        // The row vanished or was promoted between the read and the write.
        if guards_admins {
            refuse_if_target_is_platform_admin(state, customer_id).await?;
        }
        return Err(ApiError::not_found(
            texts.not_found_code,
            "customer not found",
        ));
    }

    // Nothing is evicted from memory after a delete: the tombstone (`deleted_at`) is what every
    // later request reads (VEZHA-33 F1 removed the in-memory user cache).
    Ok(StatusCode::NO_CONTENT)
}

// ── Per-server disk usage tracking & cleanup ─────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServerDiskUsage {
    pub(crate) server_id: String,
    pub(crate) row_count: i64,
    pub(crate) actual_bytes: i64,
    pub(crate) estimated_bytes: i64,
    pub(crate) oldest_record: Option<String>,
    pub(crate) newest_record: Option<String>,
    pub(crate) retention_days: i64,
}

pub(crate) async fn admin_server_disk_usage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ServerDiskUsage>>, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    // VEZHA-2 S3: the retention the schema really applies (the variable this used to read never
    // reached the database policy); see `disk_usage`.
    let retention_days: i64 = disk_usage::RAW_RETENTION_DAYS;

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(vec![]));
    };
    let met_client = met_pool.get().await?;

    // Get real table size on disk
    let total_table_bytes: i64 = met_client
        .query_one(
            "SELECT COALESCE(hypertable_size('metric_samples'), \
                    pg_total_relation_size('metric_samples'))::BIGINT AS sz",
            &[],
        )
        .await
        .map(|r| r.get("sz"))
        .unwrap_or(0);

    // Per-server row count + time range
    let rows = met_client
        .query(
            "SELECT server_id, \
                    COUNT(*) AS row_count, \
                    MIN(recorded_at) AS oldest, \
                    MAX(recorded_at) AS newest \
             FROM metric_samples \
             GROUP BY server_id",
            &[],
        )
        .await
        .map_err(|e| db_error("failed to query server disk usage", e))?;

    // Total rows across all servers (for proportional size allocation)
    let total_rows: i64 = rows.iter().map(|r| r.get::<_, i64>("row_count")).sum();
    let retention_secs = retention_days * 86400;

    let mut result = Vec::with_capacity(rows.len());
    for row in &rows {
        let server_id: String = row.get("server_id");
        let row_count: i64 = row.get("row_count");
        let oldest: Option<Timestamp> = row.get("oldest");
        let newest: Option<Timestamp> = row.get("newest");

        // Actual bytes: proportion of total table size by row count
        let actual_bytes = if total_rows > 0 {
            (total_table_bytes as f64 * row_count as f64 / total_rows as f64) as i64
        } else {
            0
        };

        // Estimated bytes: rows_per_second * retention_seconds * bytes_per_row
        let data_span_secs = match (oldest, newest) {
            (Some(o), Some(n)) => {
                let s = datetime::seconds_between(n, o) as f64;
                if s < 1.0 { 1.0 } else { s }
            }
            _ => 1.0,
        };
        let rows_per_sec = row_count as f64 / data_span_secs;
        let bytes_per_row = if row_count > 0 {
            actual_bytes as f64 / row_count as f64
        } else {
            150.0
        };
        let estimated_bytes = (rows_per_sec * retention_secs as f64 * bytes_per_row) as i64;

        result.push(ServerDiskUsage {
            server_id,
            row_count,
            actual_bytes,
            estimated_bytes,
            oldest_record: oldest.map(to_rfc3339),
            newest_record: newest.map(to_rfc3339),
            retention_days,
        });
    }

    Ok(Json(result))
}

pub(crate) async fn admin_clear_server_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let auth = require_admin(&headers, &state).await?;
    // VEZHA-90: the id is a UUID and names a server that exists before any metrics are
    // touched: the answers are those of the sibling `servers/{id}/...` routes (400
    // `invalid uuid`, 404 `server not found`). It used to be free text, always a 204.
    let server_id = parse_uuid(&server_id)?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x00080028, "metrics DB not available"))?;

    // The server's cluster is the scope of the audit row below.
    let cluster_id = {
        let pool = &state.business_db;
        let _pool_guard = pool.get().await?;
        let client: &tokio_postgres::Client = &_pool_guard;
        let row = client
            .query_opt(
                "SELECT cluster_id FROM servers WHERE id = $1",
                &[&server_id],
            )
            .await
            .map_err(|e| db_error("failed to look up server", e))?
            .ok_or_else(|| ApiError::not_found(0x0008003E, "server not found"))?;
        row.get::<_, Uuid>("cluster_id")
    };

    let met_client = met_pool.get().await?;

    let deleted = met_client
        .execute(
            "DELETE FROM metric_samples WHERE server_id = $1",
            &[&server_id.to_string()],
        )
        .await
        .map_err(|e| db_error("failed to delete server metrics", e))?;

    info!(%server_id, deleted, "cleared server metrics");

    // VEZHA-90: one audit row for the clear (who, from where, which server; never the
    // metrics, not even their count). Best-effort like every audit row of this API.
    audit_server_write(
        &state,
        &headers,
        cluster_id,
        &auth,
        server_id,
        "ServerMetricsClear",
        serde_json::json!({}),
    )
    .await;

    // VACUUM in background (can take time, don't block the response)
    let pool_clone = met_pool.clone();
    tokio::spawn(async move {
        if let Ok(client) = pool_clone.get().await {
            let _ = client.execute("VACUUM metric_samples", &[]).await;
            info!("VACUUM metric_samples completed");
        }
    });

    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn admin_vacuum_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x00080029, "metrics DB not available"))?;
    // One run at a time, bounded, not back to back (VEZHA-83): a refused call spawns nothing. The
    // run owns the gate's permit, ends in a logged and counted outcome and gives the gate back on
    // every way out; the 202 below is the answer of the call that started it.
    let conn_str = met_pool.conn_str.clone();
    state
        .metrics_vacuum
        .spawn(move |limits| vacuum_full_metric_samples(conn_str, limits))
        .map_err(|refusal| match refusal {
            vacuum_gate::Refusal::AlreadyRunning => {
                ApiError::conflict(0x0008003C, "a metrics vacuum is already running")
            }
            vacuum_gate::Refusal::TooSoon => {
                ApiError::too_many_requests(0x0008003D, "a metrics vacuum ran recently")
            }
        })?;

    Ok(StatusCode::ACCEPTED)
}

/// `VACUUM FULL metric_samples` on a connection of its own (VEZHA-83). The pool of the metrics
/// database is ONE shared connection and a server runs one statement at a time per connection, so
/// on it a long `VACUUM FULL` would queue every other metrics statement behind it; here it is a
/// new connection (bounded connect), outside any transaction (`VACUUM` cannot run inside one),
/// that is closed when the run ends, however it ends (dropping the client closes it). The
/// database enforces the bounds itself (`statement_timeout`, `lock_timeout`); the gate's tokio
/// timeout around this future is the backstop. The errors carry the database's text, never a
/// parameter (the statement has none).
pub(crate) async fn vacuum_full_metric_samples(
    conn_str: String,
    limits: vacuum_gate::VacuumLimits,
) -> Result<(), vacuum_gate::RunError> {
    use vacuum_gate::RunError;

    const CONNECT_LIMIT: StdDuration = StdDuration::from_secs(10);
    let client = connect_postgres_within(&conn_str, "metrics-vacuum", CONNECT_LIMIT)
        .await
        .map_err(|e| RunError::Failed(format!("{e:#}")))?;
    // a timeout of 0 means "none" to the server: never send one
    let ms = |d: StdDuration| d.as_millis().max(1);
    client
        .batch_execute(&format!(
            "SET statement_timeout = {}; SET lock_timeout = {}",
            ms(limits.run_limit),
            ms(limits.lock_wait_limit)
        ))
        .await
        .map_err(|e| {
            RunError::Failed(format!(
                "could not set the run bounds: {}",
                vacuum_error_text(&e)
            ))
        })?;
    match client.execute("VACUUM FULL metric_samples", &[]).await {
        Ok(_) => Ok(()),
        Err(e) if e.code() == Some(&SqlState::QUERY_CANCELED) => Err(RunError::TimedOut),
        Err(e) => Err(RunError::Failed(vacuum_error_text(&e))),
    }
}

/// What the database said, for the log: severity, message and SQLSTATE of its error (the driver's
/// own `Display` of a database error is just "db error"). Never the error's detail or hint, which
/// may quote data; the statement has no parameters in any case.
pub(crate) fn vacuum_error_text(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!(
            "{}: {} (SQLSTATE {})",
            db.severity(),
            db.message(),
            db.code().code()
        ),
        None => match std::error::Error::source(e) {
            Some(source) => format!("{e}: {source}"),
            None => e.to_string(),
        },
    }
}
