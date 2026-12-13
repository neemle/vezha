// VEZHA-208 S7b-2: the notification channels of a CLUSTER (the fourteen HTTP kinds: webhook, Slack, Teams, Discord, ...), as routes under
// `/api/clusters/{cluster_id}/notification-channels`. The legacy per-user channels (`/api/notifications/channels`: Email and Telegram) are a
// different set of routes and are untouched.
//
// Every route calls `ChannelService` (`state.channels`) and holds NO SQL, no HTTP client and no cipher: the persistence, the sealing and the
// sending are behind the ports. What lives here is the HTTP side: the sign-in, the role gates, the request bodies, the response shapes and
// the ONE table that turns a `ChannelServiceError` into a status ([`channel_error`]).
//
// # Who may do what (the existing rule of the cluster objects, `http/access.rs`; the owner's veto applies as there)
//
// | role | list, get, delivery history | create | update, delete, test send |
// |---|---|---|---|
// | platform admin, cluster Owner, grant holder | yes | yes | yes |
// | Admin | yes | yes | yes |
// | Manager | yes | yes | only a channel it created |
// | Viewer | no | no | no |
// | not a member | no | no | no |
//
// A refusal below Manager is the family's one 403 (`cluster access denied`, 0x00110002), the same for a Viewer and an outsider, logged as a
// role refusal. A channel that is not this cluster's (another cluster's, a legacy personal one, an unknown id) is the 404 of an unknown
// channel (0x00110012), whoever asks and whatever the role: the cluster of the PATH is the boundary and `ChannelService` carries it into
// every command. Modifying (update, delete, test send: it makes the server call out as the cluster) is for the creator or an Admin or above
// (`caller_may_modify_cluster_object`), and, unlike a favourite, never for a creator who was lowered to Viewer or whose account is gone:
// a channel whose creator is forgotten (`createdBy` null) is modified by an Admin or above only.
//
// # Bodies and answers
//
// JSON objects with camelCase names, read by hand (no `Json<T>` extractor): the body is capped at [`BODY_LIMIT_BYTES`] before it is
// parsed, an error names a FIELD and never echoes a value (a serde error would quote the value that did not fit, and a client may have put
// a secret in the wrong field), and an unknown field is refused. The secret fields of a kind come back as `********` when set and are
// absent when not; sent back as `********` (or left out) in an update they keep the stored value; an empty string clears one.
// Everything the use cases refuse is a 400 with the field name (0x00110011); the full table is in `rust-backend/TESTING.md`
// (`## VEZHA-208 S7b-2`, the route contract for the frontend).
//
// VEZHA-208 S7d-1 added, behind the SAME gate (`require_channel_access`: Manager or above): the `lastDelivery` of every item of the list
// (one read of the log for the whole list), the cluster-wide delivery history (`.../notification-deliveries`, keyset paging both ways) and,
// in `notification_channel_kinds.rs`, the catalog of the kinds. The contract is in `rust-backend/TESTING.md` (`## VEZHA-208 S7d-1`).

use axum::body::Body;
use axum::extract::RawQuery;
use serde_json::{Map, Value};
use vezha_application::{
    ChannelServiceError, ChannelStoreError, ChannelView, ChannelWithLastDelivery, CreateChannel,
    DeliveryRecord, LogCursor, MinSeverity, RetryPolicy, SecretError, TestSend, TestSendReport,
    UpdateChannel,
};

use crate::http::access::{
    CLUSTER_OBJECT_CREATE_MIN_ROLE, caller_may_create_cluster_objects,
    caller_may_modify_cluster_object,
};
use crate::*;

/// The most bytes of a request body (the config of a channel is at most 8 KiB; the rest of the body is a few short fields).
pub(crate) const BODY_LIMIT_BYTES: usize = 32 * 1024;

/// The page a delivery history answers when `limit` is not given, and the most it answers.
pub(crate) const DELIVERIES_DEFAULT_LIMIT: u32 = 50;
pub(crate) const DELIVERIES_MAX_LIMIT: u32 = 200;

/// The wire shape of a channel (a secret that is set is `********`, one that is not set is absent).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChannelResponse {
    id: String,
    cluster_id: Option<String>,
    kind: String,
    display_name: Option<String>,
    config: std::collections::BTreeMap<String, String>,
    enabled: bool,
    min_severity: &'static str,
    retry: RetryResponse,
    created_by: Option<String>,
    updated_by: Option<String>,
    created_at: String,
    updated_at: Option<String>,
    version: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RetryResponse {
    max_attempts: u32,
    backoff_seconds: u32,
}

pub(crate) fn channel_response(view: ChannelView) -> ChannelResponse {
    ChannelResponse {
        id: view.id.to_string(),
        cluster_id: view.cluster_id.map(|id| id.to_string()),
        kind: view.kind,
        display_name: view.display_name,
        config: view.config,
        enabled: view.enabled,
        min_severity: view.min_severity.as_str(),
        retry: RetryResponse {
            max_attempts: view.retry.max_attempts,
            backoff_seconds: view.retry.backoff_seconds,
        },
        created_by: view.created_by.map(|id| id.to_string()),
        updated_by: view.updated_by.map(|id| id.to_string()),
        created_at: to_rfc3339(view.created_at),
        updated_at: view.updated_at.map(to_rfc3339),
        version: view.version,
    }
}

/// A channel in the LIST: the channel exactly as every other route shows it (the same fields, the same values, secrets redacted) and ONE
/// field more, `lastDelivery` (VEZHA-208 S7d-1), the newest attempt through it, so the page needs no read of the log per channel.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChannelListItem {
    #[serde(flatten)]
    channel: ChannelResponse,
    /// `null` while nothing was ever sent through the channel.
    last_delivery: Option<LastDeliveryResponse>,
}

/// The summary of a channel's newest attempt: fixed words and numbers, NO error text, no dedupe key, no actor, no notification id (what the
/// redaction rules of the delivery log keep out of a list stays out of this one).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LastDeliveryResponse {
    at: String,
    outcome: String,
    severity: &'static str,
    origin: &'static str,
    latency_ms: u32,
    /// The first digit of the HTTP status of a failure (2, 3, 4, 5), `null` when there was none.
    http_class: Option<u8>,
}

pub(crate) fn list_item(item: ChannelWithLastDelivery) -> ChannelListItem {
    ChannelListItem {
        channel: channel_response(item.channel),
        last_delivery: item.last_delivery.map(|last| LastDeliveryResponse {
            at: to_rfc3339(last.at),
            outcome: last.outcome,
            severity: last.severity.as_str(),
            origin: last.origin.as_str(),
            latency_ms: last.latency_ms,
            http_class: last.http_status_class,
        }),
    }
}

/// What a test send did, as the page shows it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestSendResponse {
    delivered: bool,
    outcome: String,
    error_text: Option<String>,
    http_status_class: Option<u8>,
    latency_ms: u32,
    remote_id: Option<String>,
    logged: bool,
}

/// `text` with control characters out and at most `max` characters (the destination's own words reach the page: S7b-1 QA F-12).
fn plain_text(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn test_send_response(report: TestSendReport) -> TestSendResponse {
    TestSendResponse {
        delivered: report.delivered,
        outcome: report.outcome,
        error_text: report.error_text,
        http_status_class: report.http_status_class,
        latency_ms: report.latency_ms,
        remote_id: report
            .remote_id
            .map(|id| plain_text(&id, 200))
            .filter(|id| !id.is_empty()),
        logged: report.logged,
    }
}

/// One row of the delivery history.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeliveryResponse {
    id: i64,
    channel_id: String,
    message_id: String,
    dedupe_key: String,
    severity: &'static str,
    origin: &'static str,
    actor_id: Option<String>,
    attempt: u32,
    outcome: String,
    retryable: bool,
    retry_after_seconds: Option<u64>,
    http_status_class: Option<u8>,
    latency_ms: u32,
    error_text: Option<String>,
    created_at: String,
}

fn delivery_response(record: DeliveryRecord) -> DeliveryResponse {
    let entry = record.entry;
    DeliveryResponse {
        id: record.id,
        channel_id: entry.channel_id.to_string(),
        message_id: entry.message_id.to_string(),
        dedupe_key: entry.dedupe_key,
        severity: entry.severity.as_str(),
        origin: entry.origin.as_str(),
        actor_id: entry.actor_id.map(|id| id.to_string()),
        attempt: entry.attempt,
        outcome: entry.outcome,
        retryable: entry.retryable,
        retry_after_seconds: entry.retry_after.map(|d| d.as_secs()),
        http_status_class: entry.http_status_class,
        latency_ms: entry.latency_ms,
        error_text: entry.error_text,
        created_at: to_rfc3339(entry.at),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the one error table
// ---------------------------------------------------------------------------------------------------------------------

/// The ONE table from what the use cases say to what the route answers. A text here is a fixed word or names a field; no value, no
/// envelope, no key and no database text ever reaches it.
///
/// | `ChannelServiceError` | status | code |
/// |---|---|---|
/// | `UnknownKind` | 400 | 0x00110010 |
/// | `Invalid(detail)` | 400 | 0x00110011 (the detail names a field, never a value) |
/// | `NotFound` | 404 | 0x00110012 |
/// | `VersionConflict { current }` | 409 | 0x00110013 (the text says the version) |
/// | `LimitReached` | 409 | 0x00110014 |
/// | `RateLimited { retry_after }` | 429 | 0x00110015 and `Retry-After` |
/// | `Store(Secret(NotConfigured))` | 503 | 0x00110017, no `Retry-After` (an operator must configure the keys) |
/// | `Store(Secret(Unreadable))` | 409 | 0x00110018 (the stored secrets cannot be read: delete the channel and make it again) |
/// | `Store(Secret(TooLong))` | 400 | 0x00110011 |
/// | `Store(Secret(Failed))` | 500 | 0x00110019 |
/// | `Store(Repo(..))` | `repo_api_error`: 503 0x00090001 + `Retry-After` for a pool or lock failure, else 500 0x00FF0002 |
pub(crate) fn channel_error(error: ChannelServiceError) -> ApiError {
    match error {
        ChannelServiceError::UnknownKind => ApiError::bad_request(
            codes::ERR_CHANNEL_UNKNOWN_KIND,
            "unknown notification channel kind",
        ),
        ChannelServiceError::Invalid(e) => ApiError::bad_request(
            codes::ERR_CHANNEL_INVALID,
            format!(
                "invalid notification channel: {}",
                plain_text(&e.detail, 200)
            ),
        ),
        ChannelServiceError::NotFound => ApiError::not_found(
            codes::ERR_CHANNEL_NOT_FOUND,
            "notification channel not found",
        ),
        ChannelServiceError::VersionConflict { current } => ApiError::conflict(
            codes::ERR_CHANNEL_VERSION_CONFLICT,
            format!("the channel changed since it was read (now at version {current})"),
        ),
        ChannelServiceError::LimitReached => ApiError::conflict(
            codes::ERR_CHANNEL_LIMIT_REACHED,
            "the cluster has the most notification channels it may have",
        ),
        ChannelServiceError::RateLimited { retry_after } => ApiError::too_many_requests(
            codes::ERR_CHANNEL_TEST_RATE_LIMITED,
            "too many test sends, try again later",
        )
        .with_retry_after(retry_after.as_secs()),
        ChannelServiceError::Store(ChannelStoreError::Secret(secret)) => match secret {
            SecretError::NotConfigured => ApiError::service_unavailable(
                codes::ERR_CHANNEL_SECRETS_NOT_CONFIGURED,
                "secret storage is not configured on this server",
            ),
            SecretError::Unreadable => ApiError::conflict(
                codes::ERR_CHANNEL_SECRETS_UNREADABLE,
                "the stored secrets of this channel cannot be read: delete the channel and create it again",
            ),
            SecretError::TooLong => ApiError::bad_request(
                codes::ERR_CHANNEL_INVALID,
                "invalid notification channel: a secret value is too long",
            ),
            SecretError::Failed => {
                ApiError::internal(codes::ERR_CHANNEL_SECRETS_FAILED, "secret storage failed")
            }
        },
        ChannelServiceError::Store(ChannelStoreError::Repo(repo)) => match repo {
            // the cluster went between the check and the write
            vezha_application::RepoError::Reference { .. } => {
                ApiError::not_found(codes::ERR_CHANNEL_CLUSTER_NOT_FOUND, "cluster not found")
            }
            // QA (S7b-2, F-10): a statement the server cancelled at the pool's bound (`statement_timeout`, 15 s). A READ of a channel has no
            // transaction and so no `lock_timeout`: behind a lock held on the table (a start-up migration's ACCESS EXCLUSIVE, an operator's
            // maintenance) it waits the whole bound and used to answer the fixed 500, where a write of the same moment (a `lock_timeout` of its
            // own) answers the 503 with `Retry-After`. The same outage reads the same.
            vezha_application::RepoError::Timeout => {
                tracing::warn!(
                    "notification channel store: a statement ran out of time (a lock held on the channel table?), the answer is a 503"
                );
                ApiError::pool_unavailable()
                    .with_retry_after(super::api_error::SERVICE_UNAVAILABLE_RETRY_AFTER_SECS)
            }
            other => repo_api_error("notification channel store failed", other),
        },
        ChannelServiceError::Store(ChannelStoreError::UnknownKind) => ApiError::internal(
            codes::ERR_CHANNEL_SECRETS_FAILED,
            "notification channel store failed",
        ),
    }
}

/// [`channel_error`] for a READ of the channel store that comes before every side effect of its request (`get`, `list`, `deliveries`
/// and the read that stands before an update, a delete and a test send), VEZHA-35 PG2c-4 (PG2c-3 QA F-9). The one difference is the class a
/// write keeps as the fixed 500: a connection CUT under the statement (`ConnectionLost`: a failover, a restart, a killed backend) is the
/// retryable 503 `0x00090001` with `Retry-After: 1` for a read (nothing was written by it, so the retry cannot do anything twice), exactly
/// as every read of a gate answers it (`repo_read_api_error`). Every other failure is [`channel_error`]'s.
pub(crate) fn channel_read_error(error: ChannelServiceError) -> ApiError {
    match error {
        ChannelServiceError::Store(ChannelStoreError::Repo(
            repo @ vezha_application::RepoError::ConnectionLost,
        )) => repo_read_api_error("notification channel store failed", repo),
        other => channel_error(other),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the gates
// ---------------------------------------------------------------------------------------------------------------------

/// The cluster of the path must exist, and the caller must be at least a Manager of it (or a platform admin / the owner / a grant holder).
/// Returns the caller's rank.
pub(crate) async fn require_channel_access(
    state: &AppState,
    auth: &AuthContext,
    cluster_id: Uuid,
) -> Result<Option<u8>, ApiError> {
    // (a READ before every side effect: the retryable 503 for a cut connection, PG2c-3, PG2c-2 QA F-2)
    if cluster_owner_for_route(state, cluster_id, "failed to load cluster")
        .await?
        .is_none()
    {
        return Err(ApiError::not_found(
            codes::ERR_CHANNEL_CLUSTER_NOT_FOUND,
            "cluster not found",
        ));
    }
    let rank = get_caller_cluster_role_db(state, cluster_id, auth).await?;
    if !caller_may_create_cluster_objects(rank) {
        return Err(refuse_role(
            auth,
            GateResource::Cluster(cluster_id),
            CLUSTER_OBJECT_CREATE_MIN_ROLE,
            role_label(rank),
            codes::ERR_CHANNEL_ROLE_DENIED,
            "cluster access denied",
        ));
    }
    Ok(rank)
}

/// The channel the caller wants to modify (update, delete, test send): read through its cluster (a channel that is not this cluster's is
/// the 404), then the ownership rule of the cluster objects: its creator, or an Admin or above. Not a role refusal: the family's own 403.
async fn require_may_modify_channel(
    state: &AppState,
    auth: &AuthContext,
    rank: Option<u8>,
    cluster_id: Uuid,
    channel_id: Uuid,
) -> Result<ChannelView, ApiError> {
    let view = state
        .channels
        .get(cluster_id, channel_id)
        .await
        .map_err(channel_read_error)?;
    if !caller_may_modify_cluster_object(rank, view.created_by == Some(auth.user_id)) {
        return Err(ApiError::forbidden(
            codes::ERR_CHANNEL_MODIFY_DENIED,
            "notification channel change denied",
        ));
    }
    Ok(view)
}

// ---------------------------------------------------------------------------------------------------------------------
// the bodies
// ---------------------------------------------------------------------------------------------------------------------

fn bad_body(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(codes::ERR_CHANNEL_BODY, message)
}

/// A field name safe to put in an answer: a plain word of at most 64 characters, else a placeholder (a name can carry what the caller put
/// in it).
fn shown_name(name: &str) -> String {
    if !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        name.to_string()
    } else {
        "<invalid name>".to_string()
    }
}

/// The JSON object of a request body: the content type, the size cap (before anything is parsed) and the syntax are checked; no text of
/// the body or of the parser is in any refusal.
pub(crate) async fn read_object(
    headers: &HeaderMap,
    body: Body,
) -> Result<Map<String, Value>, ApiError> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| v == "application/json" || v.starts_with("application/json;"));
    if !is_json {
        return Err(ApiError {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: codes::ERR_CHANNEL_BODY,
            message: "the body must be application/json".to_string(),
            retry_after: None,
        });
    }
    let declared: Option<usize> = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    if declared.is_some_and(|n| n > BODY_LIMIT_BYTES) {
        return Err(too_large());
    }
    let bytes = axum::body::to_bytes(body, BODY_LIMIT_BYTES)
        .await
        .map_err(|e| {
            if e.to_string().contains("length limit") {
                too_large()
            } else {
                bad_body("the body could not be read")
            }
        })?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(bad_body("the body must be a JSON object")),
        Err(_) => Err(bad_body("the body is not valid JSON")),
    }
}

fn too_large() -> ApiError {
    ApiError {
        status: StatusCode::PAYLOAD_TOO_LARGE,
        code: codes::ERR_CHANNEL_BODY,
        message: format!("the body is larger than {BODY_LIMIT_BYTES} bytes"),
        retry_after: None,
    }
}

/// A string field: `None` when absent, an error naming the field when it is not a string or `null`.
fn string_field(
    map: &mut Map<String, Value>,
    name: &str,
    nullable: bool,
) -> Result<Option<Option<String>>, ApiError> {
    match map.remove(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(Some(text))),
        Some(Value::Null) if nullable => Ok(Some(None)),
        Some(_) => Err(bad_body(format!("{name}: must be a string"))),
    }
}

fn bool_field(map: &mut Map<String, Value>, name: &str) -> Result<Option<bool>, ApiError> {
    match map.remove(name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(_) => Err(bad_body(format!("{name}: must be true or false"))),
    }
}

fn min_severity_field(map: &mut Map<String, Value>) -> Result<Option<MinSeverity>, ApiError> {
    match map.remove("minSeverity") {
        None => Ok(None),
        Some(Value::String(word)) => MinSeverity::parse(&word)
            .map(Some)
            .ok_or_else(|| bad_body("minSeverity: must be warning or critical")),
        Some(_) => Err(bad_body("minSeverity: must be warning or critical")),
    }
}

fn whole_number(
    map: &mut Map<String, Value>,
    name: &str,
    path: &str,
) -> Result<Option<u32>, ApiError> {
    match map.remove(name) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| bad_body(format!("{path}.{name}: must be a whole number"))),
        Some(_) => Err(bad_body(format!("{path}.{name}: must be a whole number"))),
    }
}

/// The `retry` object: `None` when absent; the numbers' bounds are the use case's (a 400 with the field).
fn retry_field(map: &mut Map<String, Value>) -> Result<Option<RetryPolicy>, ApiError> {
    let Some(value) = map.remove("retry") else {
        return Ok(None);
    };
    let Value::Object(mut retry) = value else {
        return Err(bad_body("retry: must be an object"));
    };
    let attempts = whole_number(&mut retry, "maxAttempts", "retry")?;
    let backoff = whole_number(&mut retry, "backoffSeconds", "retry")?;
    if let Some(name) = retry.keys().next() {
        return Err(bad_body(format!(
            "retry.{}: unknown field",
            shown_name(name)
        )));
    }
    let default = RetryPolicy::DEFAULT;
    Ok(Some(RetryPolicy {
        max_attempts: attempts.unwrap_or(default.max_attempts),
        backoff_seconds: backoff.unwrap_or(default.backoff_seconds),
    }))
}

/// The `config` object: names are plain words (the use case checks again), every value a string.
fn config_field(
    map: &mut Map<String, Value>,
) -> Result<Option<vezha_application::ChannelConfig>, ApiError> {
    let Some(value) = map.remove("config") else {
        return Ok(None);
    };
    let Value::Object(fields) = value else {
        return Err(bad_body("config: must be an object"));
    };
    let mut config = vezha_application::ChannelConfig::new();
    for (name, value) in fields {
        match value {
            Value::String(text) => config = config.with(&name, &text),
            _ => {
                return Err(bad_body(format!(
                    "config.{}: must be a string",
                    shown_name(&name)
                )));
            }
        }
    }
    Ok(Some(config))
}

fn no_unknown_fields(map: &Map<String, Value>) -> Result<(), ApiError> {
    match map.keys().next() {
        Some(name) => Err(bad_body(format!("{}: unknown field", shown_name(name)))),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the routes
// ---------------------------------------------------------------------------------------------------------------------

/// `GET /api/clusters/{cluster_id}/notification-channels`: the channels of the cluster, oldest first, secrets redacted, each with its
/// `lastDelivery` (S7d-1: ONE read of the log for all of them, not one per channel).
pub(crate) async fn list_cluster_notification_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Json<Vec<ChannelListItem>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let channels = state
        .channels
        .list_with_last_delivery(cluster_id)
        .await
        .map_err(channel_read_error)?;
    Ok(Json(channels.into_iter().map(list_item).collect()))
}

/// `POST /api/clusters/{cluster_id}/notification-channels`: creates a channel (201). The id is made here, never taken from the caller.
pub(crate) async fn create_cluster_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    body: Body,
) -> Result<(StatusCode, Json<ChannelResponse>), ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let mut map = read_object(&headers, body).await?;
    let kind = match string_field(&mut map, "kind", false)? {
        Some(Some(kind)) => kind,
        _ => return Err(bad_body("kind: is required")),
    };
    let display_name = string_field(&mut map, "displayName", true)?.flatten();
    let config = config_field(&mut map)?.ok_or_else(|| bad_body("config: is required"))?;
    let enabled = bool_field(&mut map, "enabled")?.unwrap_or(true);
    let min_severity = min_severity_field(&mut map)?.unwrap_or(MinSeverity::Warning);
    let retry = retry_field(&mut map)?.unwrap_or(RetryPolicy::DEFAULT);
    no_unknown_fields(&map)?;
    let view = state
        .channels
        .create(CreateChannel {
            id: Uuid::new_v4(),
            cluster_id,
            actor: auth.user_id,
            client_ip: extract_client_ip(&headers),
            kind,
            display_name,
            config,
            enabled,
            min_severity,
            retry,
        })
        .await
        .map_err(channel_error)?;
    Ok((StatusCode::CREATED, Json(channel_response(view))))
}

/// `GET /api/clusters/{cluster_id}/notification-channels/{channel_id}`.
pub(crate) async fn get_cluster_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, channel_id)): AxumPath<(String, String)>,
) -> Result<Json<ChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let channel_id = parse_uuid(&channel_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let view = state
        .channels
        .get(cluster_id, channel_id)
        .await
        .map_err(channel_read_error)?;
    Ok(Json(channel_response(view)))
}

/// `PUT /api/clusters/{cluster_id}/notification-channels/{channel_id}`: changes a channel at the version the caller read. `config` and
/// `expectedVersion` are required; `displayName`, `enabled`, `minSeverity` and `retry` keep their stored value when left out
/// (`displayName: null` clears the name).
pub(crate) async fn update_cluster_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, channel_id)): AxumPath<(String, String)>,
    body: Body,
) -> Result<Json<ChannelResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let channel_id = parse_uuid(&channel_id)?;
    let rank = require_channel_access(&state, &auth, cluster_id).await?;
    let current = require_may_modify_channel(&state, &auth, rank, cluster_id, channel_id).await?;
    let mut map = read_object(&headers, body).await?;
    let expected_version = match map.remove("expectedVersion") {
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|v| *v >= 1)
            .ok_or_else(|| bad_body("expectedVersion: must be a whole number of at least 1"))?,
        _ => {
            return Err(bad_body(
                "expectedVersion: is required (the version the channel was read at)",
            ));
        }
    };
    let display_name = match string_field(&mut map, "displayName", true)? {
        Some(name) => name,
        None => current.display_name.clone(),
    };
    let config = config_field(&mut map)?.ok_or_else(|| bad_body("config: is required"))?;
    let enabled = bool_field(&mut map, "enabled")?.unwrap_or(current.enabled);
    let min_severity = min_severity_field(&mut map)?.unwrap_or(current.min_severity);
    let retry = retry_field(&mut map)?.unwrap_or(current.retry);
    no_unknown_fields(&map)?;
    let view = state
        .channels
        .update(UpdateChannel {
            cluster_id,
            id: channel_id,
            actor: auth.user_id,
            client_ip: extract_client_ip(&headers),
            expected_version,
            display_name,
            config,
            enabled,
            min_severity,
            retry,
        })
        .await
        .map_err(channel_error)?;
    Ok(Json(channel_response(view)))
}

/// `DELETE /api/clusters/{cluster_id}/notification-channels/{channel_id}` (204). Opens no secret: a channel whose stored secrets no longer
/// open can be deleted.
pub(crate) async fn delete_cluster_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, channel_id)): AxumPath<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let channel_id = parse_uuid(&channel_id)?;
    let rank = require_channel_access(&state, &auth, cluster_id).await?;
    require_may_modify_channel(&state, &auth, rank, cluster_id, channel_id).await?;
    state
        .channels
        .delete(
            cluster_id,
            channel_id,
            auth.user_id,
            extract_client_ip(&headers).as_deref(),
        )
        .await
        .map_err(channel_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/clusters/{cluster_id}/notification-channels/{channel_id}/test`: sends a fixed test message through the channel and answers
/// what the destination did (the destination's refusal is DATA in a 200, not an error). At most 5 a minute per channel and 20 a minute per
/// cluster (429 with `Retry-After`). A test to PagerDuty or Opsgenie raises a REAL incident there.
pub(crate) async fn test_cluster_notification_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, channel_id)): AxumPath<(String, String)>,
) -> Result<Json<TestSendResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let channel_id = parse_uuid(&channel_id)?;
    let rank = require_channel_access(&state, &auth, cluster_id).await?;
    require_may_modify_channel(&state, &auth, rank, cluster_id, channel_id).await?;
    let report = state
        .channels
        .test_send(TestSend {
            cluster_id,
            id: channel_id,
            actor: auth.user_id,
            message_id: Uuid::new_v4(),
        })
        .await
        .map_err(channel_error)?;
    Ok(Json(test_send_response(report)))
}

/// The query of the delivery history: `beforeId` (the id of the last row of the page before) and `limit` (1 to 200, default 50); anything
/// else is refused, and a value that is not a number is refused without being quoted.
pub(crate) fn deliveries_query(raw: Option<&str>) -> Result<(Option<i64>, u32), ApiError> {
    let (mut before, mut limit) = (None, DELIVERIES_DEFAULT_LIMIT);
    for pair in raw.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match name {
            "beforeId" => {
                before = Some(
                    value
                        .parse::<i64>()
                        .ok()
                        .filter(|v| *v >= 1)
                        .ok_or_else(|| {
                            bad_body("beforeId: must be a whole number of at least 1")
                        })?,
                );
            }
            "limit" => {
                limit = value
                    .parse::<u32>()
                    .ok()
                    .filter(|v| (1..=DELIVERIES_MAX_LIMIT).contains(v))
                    .ok_or_else(|| {
                        bad_body(format!(
                            "limit: must be a whole number from 1 to {DELIVERIES_MAX_LIMIT}"
                        ))
                    })?;
            }
            other => {
                return Err(bad_body(format!(
                    "{}: unknown parameter",
                    shown_name(other)
                )));
            }
        }
    }
    Ok((before, limit))
}

/// `GET /api/clusters/{cluster_id}/notification-channels/{channel_id}/deliveries?beforeId=&limit=`: the attempts through the channel
/// (alerts and test sends), newest first, read through the cluster AND the channel.
pub(crate) async fn list_cluster_notification_channel_deliveries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, channel_id)): AxumPath<(String, String)>,
    RawQuery(query): RawQuery,
) -> Result<Json<Vec<DeliveryResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    let channel_id = parse_uuid(&channel_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let (before, limit) = deliveries_query(query.as_deref())?;
    let rows = state
        .channels
        .deliveries(cluster_id, channel_id, before, limit)
        .await
        .map_err(channel_read_error)?;
    Ok(Json(rows.into_iter().map(delivery_response).collect()))
}

/// The query of the cluster-wide delivery history (VEZHA-208 S7d-1).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ClusterDeliveriesQuery {
    /// Only this channel's rows (a channel of THIS cluster, else the 404 of every channel route).
    pub(crate) channel: Option<Uuid>,
    /// Where the page starts.
    pub(crate) cursor: LogCursor,
    /// How many rows at most (1 to 200, default 50).
    pub(crate) limit: u32,
}

/// `channel` (a channel id), `before` (the id of the last row of the page before: the next page OLDER) or `after` (the id of the first row
/// of the page after: the next page NEWER, and `0` is before every row: the OLDEST page; never both) and `limit` (1 to 200, default 50): a closed set, each at most once, a value that
/// does not fit refused WITHOUT being quoted. A `before` past the newest row is the newest page; an `after` past it is an empty page.
pub(crate) fn cluster_deliveries_query(
    raw: Option<&str>,
) -> Result<ClusterDeliveriesQuery, ApiError> {
    let (mut channel, mut before, mut after, mut limit) = (None, None, None, None);
    let whole = |value: &str, name: &str, least: i64| -> Result<i64, ApiError> {
        // digits only: no sign, no space, no exponent (a `+` in a query is a space)
        (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.parse::<i64>().ok())
            .flatten()
            .filter(|v| *v >= least)
            .ok_or_else(|| {
                bad_body(format!(
                    "{name}: must be a whole number of at least {least}"
                ))
            })
    };
    let twice = |name: &str| bad_body(format!("{name}: given twice"));
    for pair in raw.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match name {
            "channel" => {
                if channel.is_some() {
                    return Err(twice("channel"));
                }
                channel = Some(
                    Uuid::parse_str(value)
                        .map_err(|_| bad_body("channel: must be a channel id"))?,
                );
            }
            "before" => {
                if before.is_some() {
                    return Err(twice("before"));
                }
                before = Some(whole(value, "before", 1)?);
            }
            "after" => {
                if after.is_some() {
                    return Err(twice("after"));
                }
                after = Some(whole(value, "after", 0)?);
            }
            "limit" => {
                if limit.is_some() {
                    return Err(twice("limit"));
                }
                limit = Some(
                    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| value.parse::<u32>().ok())
                        .flatten()
                        .filter(|v| (1..=DELIVERIES_MAX_LIMIT).contains(v))
                        .ok_or_else(|| {
                            bad_body(format!(
                                "limit: must be a whole number from 1 to {DELIVERIES_MAX_LIMIT}"
                            ))
                        })?,
                );
            }
            other => {
                return Err(bad_body(format!(
                    "{}: unknown parameter",
                    shown_name(other)
                )));
            }
        }
    }
    let cursor = match (before, after) {
        (Some(_), Some(_)) => return Err(bad_body("before and after: give one of them")),
        (Some(id), None) => LogCursor::Before(id),
        (None, Some(id)) => LogCursor::After(id),
        (None, None) => LogCursor::Newest,
    };
    Ok(ClusterDeliveriesQuery {
        channel,
        cursor,
        limit: limit.unwrap_or(DELIVERIES_DEFAULT_LIMIT),
    })
}

/// `GET /api/clusters/{cluster_id}/notification-deliveries?channel=&before=&after=&limit=`: the attempts through ALL the channels of the
/// cluster (alerts and test sends; a deleted channel's rows included: the log outlives its channel), newest first, keyset-paged by the
/// row's id in both directions (the page reads Older with `before`, Newer with `after`). Same gate, same row shape and same redaction as
/// the history of one channel; only rows written for THIS cluster are ever in it, whatever channel id they name. A `channel` that is not
/// this cluster's channel is the 404 of every channel route.
pub(crate) async fn list_cluster_notification_deliveries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Vec<DeliveryResponse>>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let ClusterDeliveriesQuery {
        channel,
        cursor,
        limit,
    } = cluster_deliveries_query(query.as_deref())?;
    let rows = state
        .channels
        .deliveries_of_cluster(cluster_id, channel, cursor, limit)
        .await
        .map_err(channel_read_error)?;
    Ok(Json(rows.into_iter().map(delivery_response).collect()))
}
