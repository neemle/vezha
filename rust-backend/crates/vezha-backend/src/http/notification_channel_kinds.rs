// VEZHA-208 S7d-1: the CATALOG of the notification channel kinds, `GET /api/clusters/{cluster_id}/notification-channel-kinds`: what a form
// needs to offer every kind (label, documentation link, per field its name, secret or plain, required, the input and the rules of its value
// where they are data) so the frontend drops its copied table, and whether this server can store a secret at all (the cipher is configured)
// so the administrator notice for the missing key can be shown BEFORE the first save.
//
// # One source of truth
//
// The answer is generated from the registry the service holds (`ChannelService::catalog`: every `NotificationChannel::spec`), never from a
// second table. The route's golden test (`notification_channel_kinds_tests`) pins the whole answer for the production registry; the adapter's
// tests prove every hint against the validation of its kind.
//
// # Who may read it
//
// The same people who may list the channels: Manager or above of the cluster (the gate of the family, `require_channel_access`; a Viewer
// and an outsider get the family's one 403 `0x00110002`, an unknown cluster is 404 `0x00110001`). The catalog is not a secret, it is gated
// like the rest of the family so that the page asks for ONE kind of permission.
//
// # What it never holds
//
// No secret value, no default of a secret field, no key id, no path, nothing of the configuration of the deployment but the one fact
// `secretStorage.available` (a boolean).
//
// # Caching
//
// `catalogVersion` (an integer the author of a catalog change raises) and an `ETag` (a strong validator: the SHA-256 of the body, truncated),
// with `Cache-Control: private, no-cache` and `Vary: Authorization`: the client keeps the body and asks again with `If-None-Match`, a 304
// costs a gate and no body. The role gate runs BEFORE the validator is compared, so a client that is no longer allowed learns nothing from
// a 304.

use axum::response::Response;
use serde_json::{Map, Value, json};
use sha2::Digest;
use vezha_application::{CatalogLimits, ChannelCatalog, FieldSpec, KindSpec};

use crate::http::notification_channels::require_channel_access;
use crate::*;

/// The JSON of one field: the name, whether it is secret, required and the input always; every rule only when the field has it.
pub(crate) fn field_json(field: &FieldSpec) -> Value {
    let mut out = Map::new();
    out.insert("name".into(), json!(field.name));
    out.insert("secret".into(), json!(field.secret));
    out.insert("required".into(), json!(field.required));
    out.insert("input".into(), json!(field.input.as_str()));
    if field.address {
        out.insert("address".into(), json!(true));
    }
    if let Some(min) = field.min_length {
        out.insert("minLength".into(), json!(min));
    }
    if let Some(max) = field.max_length {
        out.insert("maxLength".into(), json!(max));
    }
    if field.visible_ascii {
        out.insert("visibleAscii".into(), json!(true));
    }
    if field.https {
        out.insert("https".into(), json!(true));
    }
    if !field.hosts.is_empty() {
        out.insert("hosts".into(), json!(field.hosts));
    }
    if let Some(prefix) = field.path_prefix {
        out.insert("pathPrefix".into(), json!(prefix));
    }
    if field.no_query_fragment {
        out.insert("noQueryFragment".into(), json!(true));
    }
    if let Some(pattern) = field.pattern {
        out.insert("pattern".into(), json!(pattern));
    }
    if !field.options.is_empty() {
        out.insert("options".into(), json!(field.options));
    }
    // a default exists for a plain field only (a test pins it over the real registry); a secret field never shows one
    if let (Some(default), false) = (field.default_value, field.secret) {
        out.insert("defaultValue".into(), json!(default));
    }
    if let Some(placeholder) = field.placeholder {
        out.insert("placeholder".into(), json!(placeholder));
    }
    Value::Object(out)
}

fn kind_json(kind: &KindSpec) -> Value {
    let mut out = Map::new();
    out.insert("kind".into(), json!(kind.kind));
    out.insert("label".into(), json!(kind.label));
    out.insert("docsUrl".into(), json!(kind.docs_url));
    out.insert("raisesIncident".into(), json!(kind.raises_incident));
    if !kind.at_most_one_of.is_empty() {
        out.insert("atMostOneOf".into(), json!(kind.at_most_one_of));
    }
    out.insert(
        "fields".into(),
        Value::Array(kind.fields.iter().map(field_json).collect()),
    );
    Value::Object(out)
}

fn limits_json(limits: &CatalogLimits) -> Value {
    let bounds =
        |b: vezha_application::Bounds| json!({"min": b.min, "max": b.max, "default": b.default});
    json!({
        "maxChannelsPerCluster": limits.max_channels_per_cluster,
        "displayNameMaxLength": limits.display_name_max_length,
        "retry": {
            "maxAttempts": bounds(limits.retry_attempts),
            "backoffSeconds": bounds(limits.retry_backoff_seconds),
        },
        "minSeverity": {
            "values": ["warning", "critical"],
            "default": "warning",
        },
        "secretPlaceholder": vezha_application::REDACTED_SECRET,
        "testSend": {
            "perChannel": limits.test_send_per_channel,
            "perCluster": limits.test_send_per_cluster,
            "windowSeconds": limits.test_send_window_seconds,
        },
    })
}

/// The answer, as JSON (the source of the body, the ETag and the golden).
pub(crate) fn catalog_json(catalog: &ChannelCatalog) -> Value {
    json!({
        "catalogVersion": catalog.version,
        "secretStorage": {"available": catalog.secret_storage},
        "limits": limits_json(&catalog.limits),
        "kinds": catalog.kinds.iter().map(kind_json).collect::<Vec<_>>(),
    })
}

/// The strong validator of a body: the first sixteen bytes of its SHA-256, in hex, quoted.
pub(crate) fn etag_of(body: &[u8]) -> String {
    let digest = sha2::Sha256::digest(body);
    format!("\"{}\"", hex::encode(&digest[..16]))
}

/// Whether an `If-None-Match` header names `etag` (RFC 9110 section 13.1.2, the weak comparison a GET uses: `*`, or a comma-separated list
/// of entity-tags of which one, a `W/` prefix ignored, equals ours).
pub(crate) fn if_none_match_hits(header: Option<&str>, etag: &str) -> bool {
    let Some(header) = header else { return false };
    let header = header.trim();
    if header == "*" {
        return true;
    }
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        candidate == etag
    })
}

/// `GET /api/clusters/{cluster_id}/notification-channel-kinds`: the catalog (200, with an `ETag`), or a 304 for a client that holds this
/// version of it.
pub(crate) async fn get_cluster_notification_channel_kinds(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(cluster_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let cluster_id = parse_uuid(&cluster_id)?;
    require_channel_access(&state, &auth, cluster_id).await?;
    let body = serde_json::to_vec(&catalog_json(&state.channels.catalog())).map_err(|_| {
        ApiError::internal(
            codes::ERR_CHANNEL_SECRETS_FAILED,
            "the channel catalog could not be rendered",
        )
    })?;
    let etag = etag_of(&body);
    let validator = HeaderValue::from_str(&etag).map_err(|_| {
        ApiError::internal(
            codes::ERR_CHANNEL_SECRETS_FAILED,
            "the channel catalog could not be rendered",
        )
    })?;
    let hit = if_none_match_hits(
        headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok()),
        &etag,
    );
    let mut response = if hit {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut ok = (StatusCode::OK, body).into_response();
        ok.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        ok
    };
    let out = response.headers_mut();
    out.insert(header::ETAG, validator);
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    // QA (S7d-1, F-1): the answer depends on who asks (the gate), so a cache that stores it anyway must key it by the credential
    out.insert(header::VARY, HeaderValue::from_static("Authorization"));
    Ok(response)
}
