// VEZHA-37: web root, downloads, health, metrics export and the swagger document (slice H2).

use crate::*;

pub(crate) const SWAGGER_SPEC_JSON: &str = include_str!("../swagger.json");

pub(crate) async fn healthz() -> &'static str {
    "ok"
}

pub(crate) async fn health(State(state): State<Arc<AppState>>) -> (StatusCode, &'static str) {
    // VEZHA-33 F2: the answer comes from a real check of the database through the pool and from
    // nothing else (there is no in-memory mode that could answer "ok" while nothing works)
    let client = match state.business_db.get().await {
        Ok(g) => g,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable"),
    };
    match client.execute("SELECT 1", &[]).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "db_unavailable"),
    }
}

pub(crate) async fn serve_agent_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Response {
    // VEZHA-22 (G, QA-5; TL notes 1): the route is unauthenticated and streams ~190 MB per request,
    // so it is limited: per client address (`AGENT_DOWNLOAD_RATE_PER_MIN`, default 30) and by the
    // downloads in flight (`AGENT_DOWNLOAD_MAX_CONCURRENT`, default 16). The name is looked up
    // FIRST and only a request that has a file to serve is charged: a garbage name (or a known name
    // whose file is absent) is a 404 that costs nobody a slot, so it cannot lock the fleet out.
    // VEZHA-64 (8): the directory of the state (`AppConfig.agent_binary_dir`, the one the
    // checksums and the upgrade sidecars are read from), not the literal of the image.
    // VEZHA-208 E-UX1 (finding 8): `manifest.json` is the list of what the route CAN serve right
    // now, so the Install Agent page offers only files that exist. It is not a binary: it opens
    // no file for streaming, takes no download slot and is not charged to the download limits.
    if filename == AGENT_DOWNLOAD_MANIFEST_NAME {
        return agent_download_manifest(&state.agent_binary_dir).await;
    }
    let Some(found) = locate_agent_download(&state.agent_binary_dir, &filename).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let permit = match state.abuse.charge_download(&headers, Instant::now()) {
        Ok(permit) => permit,
        Err(refusal) => return refusal.into_response(),
    };
    stream_agent_download(found, Some(permit))
}

/// The name under which `/api/downloads/{name}` serves the manifest instead of a binary. It is not
/// in `AGENT_BINARY_FILENAMES`, so it can never name a file on disk.
pub(crate) const AGENT_DOWNLOAD_MANIFEST_NAME: &str = "manifest.json";

/// The agent binaries that can be downloaded right now, in the order of `AGENT_BINARY_FILENAMES`,
/// each with the size of the file the download route would serve (the self-extracting `.sfx` first,
/// else the raw binary: the same candidates, in the same order, as `locate_agent_download`). A name
/// with no regular file behind it is absent, so the list never offers a 404.
pub(crate) async fn present_agent_downloads(base: &Path) -> Vec<(&'static str, u64)> {
    let mut present = Vec::new();
    for filename in AGENT_BINARY_FILENAMES {
        let Some(candidates) = agent_download_candidates(base, filename) else {
            continue;
        };
        for (path, _serve_name) in candidates {
            if let Some((_file, len)) = open_regular_file(&path).await {
                present.push((*filename, len));
                break;
            }
        }
    }
    present
}

/// The manifest of the downloads this server has: `{"artifacts":[{"filename":..,"size":..}]}`.
/// Public like the downloads themselves (it names no path, no checksum and no secret, only what a
/// `GET` of the same names would answer 200 to), and never cached: it must follow the directory.
pub(crate) async fn agent_download_manifest(base: &Path) -> Response {
    let artifacts: Vec<serde_json::Value> = present_agent_downloads(base)
        .await
        .into_iter()
        .map(|(filename, size)| serde_json::json!({ "filename": filename, "size": size }))
        .collect();
    let body = serde_json::json!({ "artifacts": artifacts }).to_string();
    let mut response = Response::new(axum::body::Body::from(body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The size of one read of an agent binary being served.
pub(crate) const AGENT_DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// A regular file opened for serving, with its size; a missing file, a directory or anything
/// else that is not a file is `None`.
pub(crate) async fn open_regular_file(path: &Path) -> Option<(tokio::fs::File, u64)> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    meta.is_file().then_some((file, meta.len()))
}

/// The files that may answer a download of `filename`, best first, as `(path, name served)`: the
/// self-extracting `.sfx` (served as `<name>.sh`), then the raw binary. `None` for a name that is
/// not a known agent binary: the whitelist is the only defence of the path, nothing else the
/// caller sent reaches it. Pure (BERSERK run 2 stage 3: the path logic out of the IO).
pub(crate) fn agent_download_candidates(
    base: &Path,
    filename: &str,
) -> Option<[(PathBuf, String); 2]> {
    AGENT_BINARY_FILENAMES.contains(&filename).then(|| {
        [
            (
                base.join(format!("{filename}.sfx")),
                format!("{filename}.sh"),
            ),
            (base.join(filename), filename.to_string()),
        ]
    })
}

/// The unauthenticated download of an agent binary (VEZHA-225): the file is STREAMED, a chunk
/// at a time, with its `Content-Length`; it is never read into memory as a whole (the binary is
/// about 190 MB, and reading it per request let a few parallel requests cost the backend
/// gigabytes). The route itself (`serve_agent_download`) charges the limits between the two steps
/// below; this is the whole download without them (the tests of the streaming).
#[cfg(test)]
pub(crate) async fn agent_download_response(base: &Path, filename: &str) -> Response {
    match locate_agent_download(base, filename).await {
        Some(found) => stream_agent_download(found, None),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// An agent binary found for serving: the open file, its size and the name it is served under.
pub(crate) type FoundDownload = ((tokio::fs::File, u64), String);

/// Looks the name up: only known agent binary names, the .sfx (self-extracting) first if present,
/// else the raw one. `None` for a name that is not a known binary or has no regular file (a 404
/// that is not charged to any limit, VEZHA-22 TL notes finding 1).
pub(crate) async fn locate_agent_download(base: &Path, filename: &str) -> Option<FoundDownload> {
    let candidates = agent_download_candidates(base, filename)?;
    for (path, serve_name) in candidates {
        if let Some(opened) = open_regular_file(&path).await {
            return Some((opened, serve_name));
        }
    }
    None
}

/// The response of a found binary. The body owns the `permit` (when the route charged one): it is
/// released when the last chunk was read, a read failed, the client left (the body is dropped) or
/// the response was never polled, whichever comes first.
pub(crate) fn stream_agent_download(
    found: FoundDownload,
    permit: Option<abuse_limits::DownloadPermit>,
) -> Response {
    let ((file, len), serve_name) = found;

    // One chunk in memory at a time; a read error ends the body (the client sees a short body).
    let chunks = stream::unfold(Some((file, permit)), |state| async move {
        use tokio::io::AsyncReadExt;
        let (mut file, permit) = state?;
        let mut buf = vec![0u8; AGENT_DOWNLOAD_CHUNK_BYTES];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(bytes::Bytes::from(buf)), Some((file, permit))))
            }
            Err(e) => Some((Err(e), None)),
        }
    });

    let mut response = Response::new(axum::body::Body::from_stream(chunks));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{serve_name}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    response
}

pub(crate) async fn serve_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<
    (
        StatusCode,
        [(axum::http::header::HeaderName, &'static str); 1],
        String,
    ),
    ApiError,
> {
    // TASK-039-L — gate /metrics behind the same auth as the per-user
    // Prometheus endpoints. Previously unauthenticated; exposed total
    // user/server/cluster counts and per-server gauges to anyone with
    // network reach.  Static `PROMETHEUS_BEARER_TOKEN` env var lets
    // the scraper authenticate without an OIDC round-trip.
    // F5: the scrape or admin credential is read from the Authorization header ONLY. The cookie
    // fallback of `extract_bearer_token` serves the browser endpoints; a scraper has no cookies,
    // and an ambient cookie (a browser's) must not reach the global counts. Without a Bearer
    // header the answer is the usual 401 `0x000A0001` (a cookie-only caller is "missing bearer
    // token" here).
    if authorization_bearer_token(&headers).is_none() {
        return Err(ApiError::unauthorized(
            codes::ERR_PROMETHEUS_MISSING_BEARER,
            "missing bearer token",
        ));
    }
    let ctx = require_prometheus_auth(&headers, &state).await?;
    // VEZHA-64 (1): the exposition carries global counts (users, servers, clusters, per-server
    // gauges), so it is for a platform admin or the static scrape token (which
    // `require_prometheus_auth` answers as an admin context), not for any signed-in user.
    if !ctx.is_admin {
        return Err(ApiError::forbidden(
            codes::ERR_METRICS_ADMIN_ONLY,
            "metrics are for platform administrators",
        ));
    }

    // Update the connected agents gauge from the agent directory (VEZHA-36 O6: the registrations of the hub of this node)
    let agent_count = state.ports.agent_directory.connected_count().await;
    state.metrics.connected_agents.set(agent_count as i64);

    refresh_db_gauges(&state).await;
    // VEZHA-2 S1: the storage-health gauges of the metrics database (cached, bounded, absent without TimescaleDB)
    storage_health::refresh_gauges(&state).await;
    // VEZHA-36 O1b (F3): the counters of the NATS bus, read from the adapter (registered only with a NATS bus)
    state.metrics.nats.refresh();

    let body = state.metrics.encode();
    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        body,
    ))
}

/// Update the DB-derived gauges of `/metrics` from the business database. A scrape that cannot read them (VEZHA-214: the pool has no connection or the
/// statement fails) keeps serving, as before, the LAST values of the gauges, and now says so:
/// `vezha_db_up` is 0 while they are stale and 1 when the last scrape could read them. The
/// existing gauges keep their names and values. The first failure after a good scrape is
/// logged once at warn, and the recovery at info, not one line per scrape of an outage.
pub(crate) async fn refresh_db_gauges(state: &AppState) {
    let pool = &state.business_db;
    let read = async {
        let client = pool
            .get()
            .await
            .map_err(|e| format!("pool: 0x{:08X}", e.code))?;
        let row = client
            .query_one(
                "SELECT \
                 (SELECT COUNT(*)::BIGINT FROM servers) AS servers, \
                 (SELECT COUNT(*)::BIGINT FROM clusters) AS clusters, \
                 (SELECT COUNT(*)::BIGINT FROM app_users) AS users",
                &[],
            )
            .await
            .map_err(|e| format!("query: {e}"))?;
        Ok::<(i64, i64, i64), String>((row.get("servers"), row.get("clusters"), row.get("users")))
    };
    match read.await {
        Ok((servers, clusters, users)) => {
            state.metrics.total_servers.set(servers);
            state.metrics.total_clusters.set(clusters);
            state.metrics.total_users.set(users);
            if state.metrics.db_up.set(1) == 0 {
                info!("metrics: the database answers again; the gauges are fresh");
            }
        }
        Err(cause) => {
            if state.metrics.db_up.set(0) != 0 {
                warn!(%cause, "metrics: the database could not be read; serving the last gauges (vezha_db_up 0)");
            }
        }
    }
    // TL-V25-04: the one MCP gauge that is read from the database (no-op while MCP is off)
    crate::mcp::refresh_unfinished_gauge(state).await;
}

pub(crate) async fn metrics_empty() -> (StatusCode, &'static str) {
    (StatusCode::OK, "")
}

pub(crate) fn should_expose_swagger_ui() -> bool {
    swagger_exposed_by(&env_lookup)
}

/// VEZHA-64 (9): the swagger UI is exposed unless the deployment is production, by the same
/// definition as `AppConfig` ([`production_by`]). (Stage 2 of run 2 FIXED a divergence: this read
/// `first_present` over the four spellings, so a blank-looking or false `production=0` listed
/// before `PRODUCTION=true` shadowed the true one and the UI stayed exposed in production.)
pub(crate) fn swagger_exposed_by(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    !production_by(lookup)
}

/// Production if ANY spelling of the flag says so ([`PRODUCTION_KEYS`]: the real key and the
/// legacy `produnction` typo that `docker-compose.yml` still passes and tests pin).
pub(crate) fn production_by(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    PRODUCTION_KEYS
        .iter()
        .any(|key| lookup(key).as_deref().is_some_and(is_truthy_env_flag))
}

pub(crate) fn is_truthy_env_flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

pub(crate) async fn swagger_ui() -> Html<String> {
    Html(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vezha API Swagger UI</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = function () {
      window.ui = SwaggerUIBundle({
        url: '/swagger/v1/swagger.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        presets: [SwaggerUIBundle.presets.apis]
      });
    };
  </script>
</body>
</html>"#
            .to_string(),
    )
}

pub(crate) async fn swagger_spec() -> Response {
    let mut response = SWAGGER_SPEC_JSON.to_string().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

/// The latest agent version the server is aware of. When an agent's reported
/// version differs from this, the UI will surface an "upgrade" affordance.
/// Kept in sync with `agent/Cargo.toml` manually. 0.8.36 is the release that ships the MCP read engine
/// (`mcp_fs_v1`) and the plaintext-http grace of VEZHA-61 slice B (TL-V25-06: before it the agent with the
/// engine reported the same version as the one without).
pub(crate) const LATEST_AGENT_VERSION: &str = "0.8.36";

/// Filename list of agent binaries that may exist in the downloads directory.
/// Used both by the download route and by the startup checksum pre-compute.
pub(crate) const AGENT_BINARY_FILENAMES: &[&str] = &[
    "vezha-agent-linux-musl-x86_64",
    "vezha-agent-macos-x86_64",
    "vezha-agent-macos-aarch64",
    "vezha-agent-windows-x86_64.exe",
];
