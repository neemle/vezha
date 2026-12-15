// VEZHA-37: licences and their assignments (slice H8).
//
// VEZHA-29 S-RAW-11: every statement of this module is the `Licences` port (`state.ports.licences`, the adapter's `PgLicences`): the
// handlers keep the rules of the routes (who may call, what is validated, the answers and their codes), the port keeps the units of work
// (the advisory locks, the releases, the audit rows) and the database's day. This module names no SQL string and no database handle.

use crate::*;
use vezha_application::licences::{
    AssignLicence, AssignOutcome, AssignmentRow, CancelOutcome, CreateOutcome, IssueLicence,
    IssueOutcome, LicenceRow, NewLicence, PauseOutcome, Step, StepError,
};
use vezha_domain::licensing::is_valid_license_level;

// ── TASK-029-F: Platform admin license lifecycle ────────────────

/// The 400 of a refused licence duration: a fixed text per cause, never the value (VEZHA-130).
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

/// The routes of the licence port, for the text of the failed step ([`step_message`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LicenceOp {
    Create,
    Pause,
    Unpause,
    Cancel,
    Delete,
    Issue,
    Assign,
}

/// The text a failed step of a licence unit has always answered with (the 500 `0x00FF0002` of the statement that failed on the old
/// connection; its body carries this text, so it is part of the answer). The unit's refusals (a licence that is not there, a start date that
/// is out of range) are the port's outcomes, not steps.
pub(crate) fn step_message(op: LicenceOp, step: Step) -> &'static str {
    use LicenceOp::*;
    match (op, step) {
        (Create, Step::Date) => "failed to read the database date",
        (Create, Step::ReadBack) => "failed to load license",
        (Create, _) => "failed to create license",
        (Pause, Step::Begin) => "failed to begin the license pause",
        (Pause, Step::Lock) => "failed to lock the license for the pause",
        (Pause, Step::Lookup) => "failed to look up license",
        (Pause, Step::Commit) => "failed to commit the license pause",
        (Pause, _) => "failed to pause license",
        (Unpause, Step::Begin) => "failed to begin the license unpause",
        (Unpause, Step::Lock) => "failed to lock the license for the unpause",
        (Unpause, Step::Commit) => "failed to commit the license unpause",
        (Unpause, _) => "failed to unpause license",
        (Cancel, Step::Begin) => "failed to begin the license cancel",
        (Cancel, Step::Lock) => "failed to lock the license for the cancel",
        (Cancel, Step::Lookup) => "failed to look up license",
        (Cancel, Step::Release) => "failed to deactivate assignments",
        (Cancel, Step::Commit) => "failed to commit the license cancel",
        (Cancel, _) => "failed to cancel license",
        (Delete, Step::Begin) => "failed to begin the license delete",
        (Delete, Step::Lock) => "failed to lock the license for the delete",
        (Delete, Step::Commit) => "failed to commit the license delete",
        (Delete, _) => "failed to delete license",
        (Issue, Step::Begin) => "failed to begin the license issue",
        (Issue, Step::Lock) => "failed to lock the server for the license issue",
        (Issue, Step::Commit) => "failed to commit the license issue",
        (Issue, _) => "failed to issue license",
        (Assign, Step::Begin) => "failed to begin the license assignment",
        (Assign, Step::Lock) => "failed to lock the server for the license assignment",
        (Assign, Step::LockServerRow) => {
            "failed to lock the server's row for the license assignment"
        }
        (Assign, Step::Commit) => "failed to commit the license assignment",
        (Assign, _) => "failed to create license assignment",
    }
}

/// The answer to a failed unit: the pool's classes as every ported write answers them (`repo_api_error`), the fixed 500 with the step's
/// text for anything else.
pub(crate) fn licence_step_error(op: LicenceOp, failed: StepError) -> ApiError {
    repo_api_error(step_message(op, failed.step), failed.error)
}

/// The licence as the response shows it.
pub(crate) fn licence_response(row: &LicenceRow) -> LicenseResponse {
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
        is_active: row.active_today,
        cancelled_at: row.cancelled_at.map(to_rfc3339),
        cancel_reason: row.cancel_reason.clone(),
        cancel_comment: row.cancel_comment.clone(),
        deleted_at: row.deleted_at.map(to_rfc3339),
    }
}

/// The assignment as the response shows it.
pub(crate) fn assignment_row_response(row: &AssignmentRow) -> ServerLicenseAssignmentResponse {
    ServerLicenseAssignmentResponse {
        id: row.id.to_string(),
        server_id: row.server_id.to_string(),
        license_id: row.license_id.to_string(),
        activates_at: datetime::day_to_string(row.activates_at),
        deactivated_at: row.deactivated_at.map(datetime::day_to_string),
        is_pending: row.pending_today,
        level: row.level.clone(),
        duration_months: row.duration_months,
        end_date: datetime::day_to_string(row.end_date),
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

    // the day AFTER the DATABASE's today unless the caller gave one (VEZHA-180: the date every licence check uses): the port reads it
    let start = match payload.start_date {
        Some(ref sd) => Some(
            datetime::parse_day(sd)
                .ok_or_else(|| ApiError::bad_request(0x0008002C, "invalid start_date"))?,
        ),
        None => None,
    };
    let created = state
        .ports
        .licences
        .create(&NewLicence {
            customer: customer_id,
            level: payload.level,
            start,
            duration_months: payload.duration_months,
            created_by: auth.user_id,
            id: Uuid::new_v4(),
        })
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Create, failed))?;
    match created {
        CreateOutcome::Created(row) => Ok((StatusCode::CREATED, Json(licence_response(&row)))),
        // a start date near the last supported date can still push the end date out of range
        CreateOutcome::EndRefused(refusal) => Err(license_duration_error(refusal)),
        // VEZHA-92: a customer that is no account (the foreign key): the 400 the sibling route gives an unknown user in the body, with a
        // fixed text that echoes neither the id nor the constraint
        CreateOutcome::CustomerNotFound => Err(ApiError::bad_request(
            0x00080092,
            "customer for license was not found",
        )),
        // a start date before the first date Postgres can store (4714 BC; the supported range of the dates is wider): the 400 of any other
        // start date that is not valid, one fixed text, not a 500 (VEZHA-79 QA)
        CreateOutcome::StartOutOfRange => {
            Err(ApiError::bad_request(0x0008002C, "invalid start_date"))
        }
    }
}

pub(crate) async fn pause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
    Json(payload): Json<PauseLicenseRequest>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // the licence's advisory lock first (D3): the pause does not overtake an attach or a cancel of the same licence that is running
    let paused = state
        .ports
        .licences
        .pause(license_id, &payload.reason)
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Pause, failed))?;
    match paused {
        PauseOutcome::Paused(row) => Ok(Json(licence_response(&row))),
        // Nothing was written (the guard `cancelled_at IS NULL` is part of the UPDATE, VEZHA-86). A licence that is cancelled and not
        // deleted is a conflict; an unknown or deleted one, and one that is already paused, keep the 404 they always had (cancel answers a
        // deleted licence 404 as well).
        PauseOutcome::Cancelled => Err(ApiError::conflict(
            0x00080095,
            "license is cancelled and cannot be paused",
        )),
        PauseOutcome::NotFound => Err(ApiError::not_found(
            0x0008002E,
            "license not found or already paused",
        )),
    }
}

pub(crate) async fn unpause_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<Json<LicenseResponse>, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    // under the licence's advisory lock, as the pause (D3)
    let row = state
        .ports
        .licences
        .unpause(license_id)
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Unpause, failed))?;
    match row {
        Some(row) => Ok(Json(licence_response(&row))),
        None => Err(ApiError::not_found(
            0x00080030,
            "license not found or not paused",
        )),
    }
}

/// Deleting a licence deactivates its server assignments exactly as `cancel_license` does (`deactivated_at` = the database's today on the
/// ones not yet deactivated), in the SAME unit (VEZHA-86): an error in either step undoes the other, so no licence is deleted with its
/// assignments left active and none is deactivated for a licence that stayed. The unit runs under the licence's advisory lock (VEZHA-33
/// D3). An unknown or an already deleted licence writes nothing and is the 404. The licence's `is_active` is left alone; the server's
/// effective level does not change (the resolver already ignores a deleted licence).
pub(crate) async fn delete_license(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(license_id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&headers, &state).await?;
    let license_id = parse_uuid(&license_id)?;

    let deleted = state
        .ports
        .licences
        .delete(license_id)
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Delete, failed))?;
    if !deleted {
        return Err(ApiError::not_found(0x00080032, "license not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The customer of a licence issued to `server_id`: the maker of the server's cluster (VEZHA-35 PG2c-2), through the cluster directory (the
/// directory pool, one checkout). A server that is not there is the 404 it always was; a read that FAILS is the failure of the request (the
/// pool's 503, the fixed 500 `0x00FF0002` "failed to load server"), never "no such server" and never a customer.
pub(crate) async fn customer_of_server(
    state: &AppState,
    server_id: Uuid,
) -> Result<Uuid, ApiError> {
    Ok(state
        .ports
        .clusters
        .server_owner(server_id)
        .await
        .map_err(|e| repo_read_api_error("failed to load server", e))?
        .ok_or_else(|| ApiError::not_found(0x00080034, "server not found"))?
        .owner)
}

/// `POST /api/platform-admin/servers/{id}/issue-license`: a licence minted for ONE server. The port's unit is the old six-step statement as
/// ordered statements of one transaction under the server's advisory lock (see `Licences::issue`): the server's ingest activated, ITS
/// assignments released UNCONDITIONALLY (the VEZHA-85 owner decision, kept by BERSERK fix batch 5: with a start date in the future every
/// non-deactivated assignment, in force and pending, is replaced today and the server holds no licence until the new one starts; the
/// assign route differs on purpose, VEZHA-76), the licence and its assignment (activating on the licence's start date), and the one
/// `LicenseIssue` audit row (VEZHA-82). The response is the licence with its label judged on the database's day.
pub(crate) async fn issue_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(server_id): AxumPath<String>,
    Json(payload): Json<IssueLicenseToServerRequest>,
) -> Result<(StatusCode, Json<LicenseResponse>), ApiError> {
    let auth = require_admin(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    let customer_id = customer_of_server(&state, server_id).await?;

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

    let issued = state
        .ports
        .licences
        .issue(&IssueLicence {
            server_id,
            licence_id: Uuid::new_v4(),
            customer: customer_id,
            level: payload.level,
            start: start_date,
            duration_months,
            end: end_date,
            admin: auth.user_id,
            assignment_id: Uuid::new_v4(),
            ip: extract_client_ip(&headers),
        })
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Issue, failed))?;
    match issued {
        IssueOutcome::Issued(row) => Ok((StatusCode::CREATED, Json(licence_response(&row)))),
        // the server was deleted between the lookup and the unit: nothing was written
        IssueOutcome::ServerNotFound => Err(ApiError::not_found(0x00080034, "server not found")),
        // a start before the first date Postgres can store is the route's own 400 (VEZHA-79), nothing is written
        IssueOutcome::StartOutOfRange => {
            Err(ApiError::bad_request(0x00080035, "invalid start_date"))
        }
    }
}

// ── TASK-029-C: Server license assignments + log ────────────────

pub(crate) async fn list_server_license_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<Vec<ServerLicenseAssignmentResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1): it asks the directory pool
    require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;

    let rows = state
        .ports
        .licences
        .assignments(server_id)
        .await
        .map_err(|e| repo_read_api_error("failed to list license assignments", e))?;
    Ok(Json(rows.iter().map(assignment_row_response).collect()))
}

/// `POST /api/clusters/{c}/servers/{s}/license-assignments`: an existing licence attached to a server (VEZHA-67). The port's unit holds the
/// server's and the licence's advisory locks (VEZHA-33 S1) and does what the old single statement did, as ordered statements:
///
/// * the assignment is inserted FROM the licence's row, so a licence id that does not exist inserts nothing (the check of the licence's
///   existence lives in the unit; a platform admin is not asked whose licence it is). It activates on the DATABASE's today (VEZHA-76, an
///   orchestrator default pending the owner's veto): the previous assignment, closed with today's date, stops licensing the server today and
///   the new one licenses it from today: exactly one in force, no gap day, no overlap day;
/// * the server's other assignments are deactivated only when the new licence is in force today (BERSERK fix batch 1): a licence that does not
///   license the server today (the DEFAULT create route starts it TOMORROW) would leave the server with no licence at all, the original
///   VEZHA-76 bug, so then the previous assignment stays active and the new one is stored next to it (the answer is still 201). Known limit:
///   the previous assignment is not closed when the new licence later starts, so the two then license the server together and the higher
///   level wins;
/// * the one `LicenseAssign` audit row of EVERY successful attach (VEZHA-82, VEZHA-194), the caller as the actor; a failing audit insert
///   fails the whole unit: the attach answers 500 and nothing changed;
/// * no row means the licence does not exist, or (VEZHA-164) that it is a customer's free trial that another server holds right now: a
///   trial is bound to ONE server, so the attach is refused the way an unknown licence is.
pub(crate) async fn assign_license_to_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Json(payload): Json<AssignLicenseRequest>,
) -> Result<(StatusCode, Json<ServerLicenseAssignmentResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;
    let license_id = parse_uuid(&payload.license_id)?;

    // the two gates first (VEZHA-35 PG2c-2, PG2c-1b QA F-1): both ask the directory pool
    require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;
    // VEZHA-73: the denial happens BEFORE the current assignment is deactivated below.
    require_license_of_cluster_owner_db(&state, server_id, license_id, &auth).await?;

    let assigned = state
        .ports
        .licences
        .assign(&AssignLicence {
            server_id,
            licence_id: license_id,
            assignment_id: Uuid::new_v4(),
            // VEZHA-194: every successful attach leaves one audit row, the caller (owner, cluster Admin or platform admin) as the actor
            caller: auth.user_id,
            ip: extract_client_ip(&headers),
        })
        .await
        .map_err(|failed| licence_step_error(LicenceOp::Assign, failed))?;
    match assigned {
        AssignOutcome::Assigned(row) => {
            Ok((StatusCode::CREATED, Json(assignment_row_response(&row))))
        }
        // a server that is being deleted is the not-found, not a deadlock
        AssignOutcome::ServerNotFound => Err(ApiError::not_found(0x00FF0003, "server not found")),
        AssignOutcome::LicenceNotFound => Err(ApiError::not_found(0x00080039, "license not found")),
    }
}

pub(crate) async fn get_server_license_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Vec<DailyLicenseLogResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id = parse_uuid(&server_id)?;

    // the gate first (VEZHA-35 PG2c-2, PG2c-1b QA F-1)
    require_server_cluster_admin_db(&state, Some(&cluster_id), server_id, &auth).await?;

    // `daily_license_logs` is a table of the legacy `.NET` schema: a database without it answers an empty log (the port asks the catalogue
    // first); a failure to ask is a failure of the request
    let from_date = params.get("from").and_then(|s| datetime::parse_day(s));
    let to_date = params.get("to").and_then(|s| datetime::parse_day(s));

    let rows = state
        .ports
        .licences
        .log(server_id, from_date, to_date)
        .await
        .map_err(|failed| {
            let message = match failed.step {
                Step::Probe => "failed to inspect database schema",
                _ => "failed to load license log",
            };
            repo_read_api_error(message, failed.error)
        })?;
    Ok(Json(
        rows.into_iter()
            .map(|row| DailyLicenseLogResponse {
                id: row.id.to_string(),
                server_id: row.server_id.to_string(),
                server_name: row.server_name,
                license_id: row.license_id.map(|u| u.to_string()),
                date: datetime::day_to_string(row.date),
                level: row.level,
            })
            .collect(),
    ))
}

/// What `cancel_license` needs of a cancel's outcome, in one place with the other licence routes.
pub(crate) fn cancel_outcome_response(
    outcome: CancelOutcome,
) -> Result<Json<LicenseResponse>, ApiError> {
    match outcome {
        CancelOutcome::Cancelled(row) => Ok(Json(licence_response(&row))),
        CancelOutcome::NotFound => Err(ApiError::not_found(0x00080008, "license not found")),
        CancelOutcome::AlreadyCancelled => {
            Err(ApiError::conflict(0x00080009, "license already cancelled"))
        }
    }
}
