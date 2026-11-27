// VEZHA-37: licences and their assignments (slice H8).

use crate::*;

pub(crate) fn license_duration_error(refusal: license_duration::DurationRefusal) -> ApiError {
    match refusal {
        license_duration::DurationRefusal::MonthsOutOfRange => ApiError::bad_request(
            0x0008003A,
            format!(
                "durationMonths must be between {} and {}",
                license_duration::MIN_DURATION_MONTHS,
                license_duration::MAX_DURATION_MONTHS
            ),
        ),
        license_duration::DurationRefusal::EndDateOutOfRange => {
            ApiError::bad_request(0x0008003B, "license end date is out of range")
        }
    }
}

pub(crate) async fn create_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateLicenseRequest>,
) -> Result<(StatusCode, Json<LicenseResponse>), ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let customer_id = parse_uuid(&payload.customer_id)?;

    if !is_valid_license_level(&payload.level) {
        return Err(ApiError::bad_request(0x0008002A, "invalid license level"));
    }
    // a client-controlled count: checked before anything else is touched (VEZHA-130)
    license_duration::months(payload.duration_months).map_err(license_duration_error)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let start_date = if let Some(ref sd) = payload.start_date {
        datetime::parse_day(sd)
            .ok_or_else(|| ApiError::bad_request(0x0008002C, "invalid start_date"))?
    } else {
        // the day after the DATABASE's today, the date every licence check uses (VEZHA-180)
        client
            .query_one("SELECT CURRENT_DATE + 1", &[])
            .await
            .map_err(|e| db_error("failed to read the database date", e))?
            .get::<_, Day>(0)
    };
    // a start date near the last supported date can still push the end date out of range
    let end_date = license_duration::end_date(start_date, payload.duration_months)
        .map_err(license_duration_error)?;

    let id = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO licenses \
             (id, customer_id, level, start_date, duration_months, end_date, \
              created_by_user_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &id,
                &customer_id,
                &payload.level,
                &start_date,
                &payload.duration_months,
                &end_date,
                &auth.user_id,
            ],
        )
        .await
        .map_err(license_insert_error)?;

    let row = client
        .query_one(
            concat!(
                "SELECT id, customer_id, level, start_date, duration_months, \
                        end_date, paused_at, pause_reason, created_by_user_id, \
                        created_at, is_active, cancelled_at, cancel_reason, \
                        cancel_comment, deleted_at, ",
                license_is_active_today!(),
                " FROM licenses WHERE id = $1"
            ),
            &[&id],
        )
        .await
        .map_err(|e| db_error("failed to load license", e))?;

    Ok((StatusCode::CREATED, Json(license_response_from_row(&row))))
}

pub(crate) async fn pause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
    Json(payload): Json<PauseLicenseRequest>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    // the licence's advisory lock first (D3, `lock_license`): the pause does not overtake an
    // attach or a cancel of the same licence that is running
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license pause", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the pause", e))?;
    let row = tx
        .query_opt(
            concat!(
                "UPDATE licenses SET paused_at = NOW(), pause_reason = $2 \
                 WHERE id = $1 AND paused_at IS NULL AND deleted_at IS NULL \
                   AND cancelled_at IS NULL \
                 RETURNING id, customer_id, level, start_date, duration_months, \
                           end_date, paused_at, pause_reason, created_by_user_id, \
                           created_at, is_active, cancelled_at, cancel_reason, \
                           cancel_comment, deleted_at, ",
                license_is_active_today!()
            ),
            &[&license_id, &payload.reason],
        )
        .await
        .map_err(|e| db_error("failed to pause license", e))?;

    let Some(row) = row else {
        // Nothing was written (the guard `cancelled_at IS NULL` is part of the UPDATE, VEZHA-86).
        // A licence that is cancelled and not deleted is a conflict; an unknown or deleted one,
        // and one that is already paused, keep the 404 they always had (cancel answers a deleted
        // licence 404 as well).
        let cancelled = tx
            .query_opt(
                "SELECT 1 FROM licenses \
                 WHERE id = $1 AND deleted_at IS NULL AND cancelled_at IS NOT NULL",
                &[&license_id],
            )
            .await
            .map_err(|e| db_error("failed to look up license", e))?;
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license pause", e))?;
        if cancelled.is_some() {
            return Err(ApiError::conflict(
                0x00080095,
                "license is cancelled and cannot be paused",
            ));
        }
        return Err(ApiError::not_found(
            0x0008002E,
            "license not found or already paused",
        ));
    };
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license pause", e))?;

    Ok(Json(license_response_from_row(&row)))
}

pub(crate) async fn unpause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    // under the licence's advisory lock, as the pause (D3, `lock_license`)
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license unpause", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the unpause", e))?;
    let row = tx
        .query_opt(
            concat!(
                "UPDATE licenses SET paused_at = NULL, pause_reason = NULL \
                 WHERE id = $1 AND paused_at IS NOT NULL AND deleted_at IS NULL \
                 RETURNING id, customer_id, level, start_date, duration_months, \
                           end_date, paused_at, pause_reason, created_by_user_id, \
                           created_at, is_active, cancelled_at, cancel_reason, \
                           cancel_comment, deleted_at, ",
                license_is_active_today!()
            ),
            &[&license_id],
        )
        .await
        .map_err(|e| db_error("failed to unpause license", e))?;
    let Some(row) = row else {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license unpause", e))?;
        return Err(ApiError::not_found(
            0x00080030,
            "license not found or not paused",
        ));
    };
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license unpause", e))?;

    Ok(Json(license_response_from_row(&row)))
}

pub(crate) async fn delete_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    // The licence's advisory lock first (D3, `lock_license`): the statement takes its snapshot
    // when it starts and only then waits for the rows, so an attach that is running (it holds the
    // lock) would otherwise leave its new assignment active under a deleted licence.
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license delete", e))?;
    lock_license(&tx, license_id)
        .await
        .map_err(|e| db_error("failed to lock the license for the delete", e))?;
    let deleted = tx
        .query_opt(DELETE_LICENSE_SQL, &[&license_id])
        .await
        .map_err(|e| db_error("failed to delete license", e))?;
    if deleted.is_none() {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license delete", e))?;
        return Err(ApiError::not_found(0x00080032, "license not found"));
    }
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license delete", e))?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) const DELETE_LICENSE_SQL: &str = "WITH deleted AS ( \
       UPDATE licenses SET deleted_at = NOW() \
       WHERE id = $1 AND deleted_at IS NULL RETURNING id \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE license_id IN (SELECT id FROM deleted) AND deactivated_at IS NULL RETURNING id \
     ) \
     SELECT id FROM deleted";

pub(crate) const ISSUE_LICENSE_SQL: &str = concat!(
    "WITH locked AS ( \
       UPDATE servers SET ingest_mode = 'Active' WHERE id = $1 RETURNING id, cluster_id \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE server_id = (SELECT id FROM locked) AND deactivated_at IS NULL \
       RETURNING id \
     ), new_license AS ( \
       INSERT INTO licenses \
         (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
       SELECT $2::uuid, $3::uuid, $4::text, $5::date, $6::int4, $7::date, $8::uuid \
       FROM locked \
       RETURNING * \
     ), new_assignment AS ( \
       INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
       SELECT $9::uuid, locked.id, new_license.id, $5::date FROM locked, new_license \
       RETURNING id \
     ), audit AS ( \
       INSERT INTO audit_log \
         (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
       SELECT gen_random_uuid(), locked.cluster_id, $8::uuid, 'LicenseIssue', 'Server', locked.id, \
              jsonb_build_object('license_id', new_license.id, 'level', new_license.level, \
                                 'assignment_id', new_assignment.id), \
              $10::text \
       FROM locked, new_license, new_assignment \
       RETURNING id \
     ) \
     SELECT id, customer_id, level, start_date, duration_months, end_date, paused_at, \
            pause_reason, created_by_user_id, created_at, is_active, cancelled_at, \
            cancel_reason, cancel_comment, deleted_at, ",
    license_is_active_today!(),
    " FROM new_license WHERE EXISTS (SELECT 1 FROM new_assignment)"
);

pub(crate) const LICENSE_SERVER_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license-server:' || $1::uuid::text, 0))";

pub(crate) const LICENSE_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(\
     hashtextextended('vezha:license:' || $1::uuid::text, 0))";

pub(crate) async fn lock_server_licenses(
    tx: &pg_pool::Tx<'_>,
    server_id: Uuid,
    license_id: Option<Uuid>,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(LICENSE_SERVER_LOCK_SQL, &[&server_id]).await?;
    if let Some(license_id) = license_id {
        tx.execute(LICENSE_LOCK_SQL, &[&license_id]).await?;
    }
    Ok(())
}

pub(crate) async fn lock_license(
    tx: &pg_pool::Tx<'_>,
    license_id: Uuid,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(LICENSE_LOCK_SQL, &[&license_id]).await?;
    Ok(())
}

pub(crate) async fn issue_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Json(payload): Json<IssueLicenseToServerRequest>,
) -> Result<(StatusCode, Json<LicenseResponse>), ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 500 "DB required")
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    let server_meta = client
        .query_opt(
            "SELECT s.cluster_id, c.owner_id FROM servers s \
             JOIN clusters c ON c.id = s.cluster_id WHERE s.id = $1",
            &[&server_id],
        )
        .await
        .map_err(|e| db_error("failed to load server", e))?
        .ok_or_else(|| ApiError::not_found(0x00080034, "server not found"))?;
    let customer_id: Uuid = server_meta.get("owner_id");

    // every refusal comes before the first write (VEZHA-85); the level is one of the set the
    // create route accepts
    if !is_valid_license_level(&payload.level) {
        return Err(ApiError::bad_request(0x00080040, "invalid license level"));
    }
    let start_date = datetime::parse_day(&payload.start_date)
        .ok_or_else(|| ApiError::bad_request(0x00080035, "invalid start_date"))?;
    let end_date = datetime::parse_day(&payload.end_date)
        .ok_or_else(|| ApiError::bad_request(0x00080036, "invalid end_date"))?;
    // the same day is a licence of 0 months, as the create route's 0 months is; only an end
    // BEFORE the start is refused
    if end_date < start_date {
        return Err(ApiError::bad_request(
            0x00080041,
            "end_date must not be before start_date",
        ));
    }
    let (end_year, end_month) = datetime::year_month(end_date);
    let (start_year, start_month) = datetime::year_month(start_date);
    let duration_months = (end_year - start_year) * 12 + (end_month as i32 - start_month as i32);

    let license_id = Uuid::new_v4();
    let assignment_id = Uuid::new_v4();
    // VEZHA-33 S1 (D3, the owner-delegated decision): the statement runs in a transaction that
    // first takes the server's advisory lock, so two issues for one server on two pooled
    // connections serialise and the second one's statement (whose snapshot is taken AFTER the lock)
    // sees and deactivates the first one's assignment
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license issue", e))?;
    lock_server_licenses(&tx, server_id, None)
        .await
        .map_err(|e| db_error("failed to lock the server for the license issue", e))?;
    let ip = extract_client_ip(&headers);
    let row = tx
        .query_opt(
            ISSUE_LICENSE_SQL,
            &[
                &server_id,
                &license_id,
                &customer_id,
                &payload.level,
                &start_date,
                &duration_months,
                &end_date,
                &auth.user_id,
                &assignment_id,
                &ip,
            ],
        )
        .await
        .map_err(issue_license_error)?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license issue", e))?;
    // the server was deleted between the lookup and the statement: nothing was written
    let row = row.ok_or_else(|| ApiError::not_found(0x00080034, "server not found"))?;

    Ok((StatusCode::CREATED, Json(license_response_from_row(&row))))
}

pub(crate) async fn list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;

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

pub(crate) const ASSIGN_LICENSE_SQL: &str = concat!(
    "WITH new_assignment AS ( \
       INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
       SELECT $3::uuid, $1::uuid, l.id, CURRENT_DATE FROM licenses l WHERE l.id = $2::uuid \
         AND (NOT l.is_trial OR NOT EXISTS ( \
               SELECT 1 FROM server_license_assignments held \
               WHERE held.license_id = l.id AND held.deactivated_at IS NULL \
                 AND held.server_id <> $1::uuid)) \
       RETURNING id, server_id, license_id, activates_at, deactivated_at \
     ), released AS ( \
       UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE \
       WHERE server_id = $1::uuid AND deactivated_at IS NULL \
         AND EXISTS (SELECT 1 FROM new_assignment) \
         AND EXISTS (SELECT 1 FROM licenses nl WHERE nl.id = $2::uuid AND ",
    licence_in_force_today!("nl"),
    ") \
       RETURNING id \
     ), audit AS ( \
       INSERT INTO audit_log \
         (id, cluster_id, actor_id, action, resource_type, resource_id, metadata, ip) \
       SELECT gen_random_uuid(), s.cluster_id, $4::uuid, 'LicenseAssign', 'Server', s.id, \
              jsonb_build_object('license_id', new_assignment.license_id, \
                                 'assignment_id', new_assignment.id), \
              $5::text \
       FROM new_assignment JOIN servers s ON s.id = new_assignment.server_id \
       RETURNING id \
     ) \
     SELECT sla.id, sla.server_id, sla.license_id, sla.activates_at, sla.deactivated_at, ",
    assignment_is_pending_today!(),
    ", l.level, l.duration_months, l.end_date \
     FROM new_assignment sla JOIN licenses l ON l.id = sla.license_id"
);

pub(crate) async fn assign_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<AssignLicenseRequest>,
) -> Result<(StatusCode, Json<ServerLicenseAssignmentResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    let license_id = parse_uuid(&payload.license_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was the 400 "license
    // assignments require database")
    let pool = &state.business_db;

    let mut _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;
    // VEZHA-73: the denial happens BEFORE the current assignment is deactivated below.
    require_license_of_cluster_owner_db(client, server_id, license_id, &auth).await?;

    // ONE statement (VEZHA-67): the licence's existence, the new assignment and the closing of
    // the current ones stand or fall together. No row at all means the licence does not exist
    // and nothing was written (the answer owners and Admins already get from the check above).
    let assignment_id = Uuid::new_v4();
    // VEZHA-194: every successful attach leaves one audit row, the caller (owner, cluster Admin
    // or platform admin) as the actor.
    let ip = extract_client_ip(&headers);
    // VEZHA-33 S1 (D3): the same transaction and advisory locks as the issue (the server's, then
    // the licence's: a trial is bound to one server, and two attaches of it to two servers must
    // not both pass its "held elsewhere" check), then the one statement
    let tx = _pool_guard
        .begin()
        .await
        .map_err(|e| db_error("failed to begin the license assignment", e))?;
    lock_server_licenses(&tx, server_id, Some(license_id))
        .await
        .map_err(|e| db_error("failed to lock the server for the license assignment", e))?;
    // the server's row FOR KEY SHARE BEFORE the statement (D3 TL review F1): the attach then takes
    // its locks in the order of `delete_server` (the server's row first, the assignments after), and
    // a server that is being deleted is the not-found, not a deadlock between the two
    let present = tx
        .query_opt(
            "SELECT 1 FROM servers WHERE id = $1 FOR KEY SHARE",
            &[&server_id],
        )
        .await
        .map_err(|e| {
            db_error(
                "failed to lock the server's row for the license assignment",
                e,
            )
        })?;
    if present.is_none() {
        tx.rollback()
            .await
            .map_err(|e| db_error("failed to end the license assignment", e))?;
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    }
    let row = tx
        .query_opt(
            ASSIGN_LICENSE_SQL,
            &[&server_id, &license_id, &assignment_id, &auth.user_id, &ip],
        )
        .await
        .map_err(|e| db_error("failed to create license assignment", e))?;
    tx.commit()
        .await
        .map_err(|e| db_error("failed to commit the license assignment", e))?;
    let row = row.ok_or_else(|| ApiError::not_found(0x00080039, "license not found"))?;

    Ok((
        StatusCode::CREATED,
        Json(assignment_response_from_row(&row)),
    ))
}

pub(crate) async fn get_server_license_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Vec<DailyLicenseLogResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // VEZHA-33 D3: the pool's 503 without a business database (it was a 200 with an empty list)
    let pool = &state.business_db;

    let _pool_guard = pool.get().await?;
    let client: &tokio_postgres::Client = &*_pool_guard;
    require_server_cluster_admin_db(client, Some(&cluster_id), server_id, &auth).await?;

    // Check if daily_license_logs table exists
    if !table_exists(client, "daily_license_logs").await? {
        return Ok(Json(vec![]));
    }

    let from_date = params.get("from").and_then(|s| datetime::parse_day(s));
    let to_date = params.get("to").and_then(|s| datetime::parse_day(s));

    let rows = match (from_date, to_date) {
        (Some(f), Some(t)) => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 \
                       AND dll.date >= $2 AND dll.date <= $3 \
                     ORDER BY dll.date DESC",
                    &[&server_id, &f, &t],
                )
                .await
        }
        (Some(f), None) => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 AND dll.date >= $2 \
                     ORDER BY dll.date DESC",
                    &[&server_id, &f],
                )
                .await
        }
        _ => {
            client
                .query(
                    "SELECT dll.id, dll.server_id, s.name AS server_name, \
                            dll.license_id, dll.date, dll.level \
                     FROM daily_license_logs dll \
                     JOIN servers s ON s.id = dll.server_id \
                     WHERE dll.server_id = $1 \
                     ORDER BY dll.date DESC \
                     LIMIT 90",
                    &[&server_id],
                )
                .await
        }
    }
    .map_err(|e| db_error("failed to load license log", e))?;

    let results = rows
        .iter()
        .map(|row| DailyLicenseLogResponse {
            id: row.get::<_, Uuid>("id").to_string(),
            server_id: row.get::<_, Uuid>("server_id").to_string(),
            server_name: row.get("server_name"),
            license_id: row
                .get::<_, Option<Uuid>>("license_id")
                .map(|u| u.to_string()),
            date: datetime::day_to_string(row.get::<_, Day>("date")),
            level: row.get("level"),
        })
        .collect();
    Ok(Json(results))
}
