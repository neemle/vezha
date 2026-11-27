// VEZHA-37: the historical metrics routes (slice H9).

use crate::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MetricsRangeResponse {
    pub(crate) earliest: Option<String>,
    pub(crate) latest: Option<String>,
}

pub(crate) const METRICS_RANGE_SQL: &str = "SELECT \
         LEAST(agg.earliest, raw.earliest) AS earliest, \
         GREATEST(agg.latest, raw.latest) AS latest \
     FROM \
         (SELECT MIN(bucket) AS earliest, MAX(bucket) AS latest \
            FROM metric_samples_1m WHERE server_id = $1) agg, \
         (SELECT MIN(recorded_at) AS earliest, MAX(recorded_at) AS latest \
            FROM metric_samples WHERE server_id = $1) raw";

pub(crate) async fn load_metrics_range(
    met_client: &tokio_postgres::Client,
    server_id: &str,
) -> Result<(Option<Timestamp>, Option<Timestamp>), tokio_postgres::Error> {
    let row = met_client
        .query_one(METRICS_RANGE_SQL, &[&server_id])
        .await?;
    Ok((row.get("earliest"), row.get("latest")))
}

pub(crate) async fn get_metrics_range(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
) -> Result<Json<MetricsRangeResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_uuid = parse_uuid(&server_id)?;

    let biz_pool = &state.business_db;

    let biz_guard = biz_pool.get().await?;
    let biz_client: &tokio_postgres::Client = &*biz_guard;
    require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    // VEZHA-33 D3 QA F4: the business connection is held for the gate only.
    drop(biz_guard);

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(MetricsRangeResponse {
            earliest: None,
            latest: None,
        }));
    };
    let met_client = met_pool.get().await?;

    let (earliest, latest) = load_metrics_range(&met_client, &server_id)
        .await
        .map_err(|e| db_error("failed to query metrics range", e))?;

    Ok(Json(MetricsRangeResponse {
        earliest: earliest.map(to_rfc3339),
        latest: latest.map(to_rfc3339),
    }))
}

pub(crate) async fn get_historical_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HistoricalMetricsQuery>,
) -> Result<Json<HistoricalMetricsResponse>, ApiError> {
    let auth = require_user(&headers, &state).await?;
    let server_id_str = server_id.clone();
    let server_uuid = parse_uuid(&server_id)?;

    let interval = params.interval_minutes.clamp(1, 60);

    let biz_pool = &state.business_db;

    let biz_guard = biz_pool.get().await?;
    let biz_client: &tokio_postgres::Client = &*biz_guard;
    require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    // VEZHA-33 D3 QA F4: the business connection is held for the gate only.
    drop(biz_guard);

    let Some(ref met_pool) = state.metrics_db else {
        return Ok(Json(HistoricalMetricsResponse {
            interval_minutes: interval,
            host_metrics: vec![],
            process_metrics: vec![],
        }));
    };
    let met_client = met_pool.get().await?;

    // Parse optional from/to; if absent, query all data for this server
    let parse_dt = |s: &str| -> Result<Timestamp, ApiError> {
        datetime::parse_rfc3339(s)
            .or_else(|| datetime::parse_naive_utc(s))
            .ok_or_else(|| ApiError::bad_request(0x000A0003, "invalid datetime"))
    };

    let from_dt = match &params.from {
        Some(s) if !s.is_empty() => Some(parse_dt(s)?),
        _ => None,
    };
    let to_dt = match &params.to {
        Some(s) if !s.is_empty() => Some(parse_dt(s)?),
        _ => None,
    };

    // Query the 1-minute continuous aggregate (TASK-042-C). Real-time
    // aggregation unions materialised data with raw recent rows, so
    // the freshest minute is always present. Sample counts are stored
    // in the CAGG so we can do a properly weighted average when
    // collapsing N 1-minute buckets into a coarser bucket.
    let rows = match (from_dt, to_dt) {
        (Some(f), Some(t)) => {
            met_client
                .query(
                    "SELECT \
                         date_trunc('hour', bucket, 'UTC') \
                           + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $4) \
                             * ($4 || ' minutes')::interval AS coarse, \
                         metric_key, \
                         SUM(avg_val * sample_count) \
                             / NULLIF(SUM(sample_count), 0) AS avg_val, \
                         MIN(min_val) AS min_val, \
                         MAX(max_val) AS max_val \
                     FROM metric_samples_1m \
                     WHERE server_id = $1 \
                       AND bucket >= $2 AND bucket <= $3 \
                     GROUP BY coarse, metric_key \
                     ORDER BY coarse ASC, metric_key ASC",
                    &[&server_id_str, &f, &t, &interval],
                )
                .await
        }
        _ => {
            met_client
                .query(
                    "SELECT \
                         date_trunc('hour', bucket, 'UTC') \
                           + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $2) \
                             * ($2 || ' minutes')::interval AS coarse, \
                         metric_key, \
                         SUM(avg_val * sample_count) \
                             / NULLIF(SUM(sample_count), 0) AS avg_val, \
                         MIN(min_val) AS min_val, \
                         MAX(max_val) AS max_val \
                     FROM metric_samples_1m \
                     WHERE server_id = $1 \
                     GROUP BY coarse, metric_key \
                     ORDER BY coarse ASC, metric_key ASC",
                    &[&server_id_str, &interval],
                )
                .await
        }
    }
    .map_err(|e| db_error("failed to query historical metrics", e))?;

    let host_metrics: Vec<MetricBucket> = rows
        .iter()
        .map(|row| MetricBucket {
            bucket: to_rfc3339(row.get("coarse")),
            metric_key: row.get("metric_key"),
            avg: row.get("avg_val"),
            min: row.get("min_val"),
            max: row.get("max_val"),
        })
        .collect();

    Ok(Json(HistoricalMetricsResponse {
        interval_minutes: interval,
        host_metrics,
        process_metrics: vec![],
    }))
}

pub(crate) const HISTORY_MAX_CHUNKS: i64 = 24 * 100;

pub(crate) fn plan_history_chunks(start: Timestamp, end: Timestamp) -> Vec<(Timestamp, Timestamp)> {
    let mut chunks = Vec::new();
    let hours = (datetime::seconds_between(end, start) + 3599) / 3600;
    let mut cursor = datetime::plus_hours(start, (hours - HISTORY_MAX_CHUNKS).max(0));
    while cursor < end {
        let chunk_end = datetime::plus_hours(cursor, 1).min(end);
        chunks.push((cursor, chunk_end));
        cursor = chunk_end;
    }
    chunks
}

pub(crate) const ERR_HISTORY_STREAM_BOUND: u64 = 0x000E0006;

pub(crate) fn parse_history_bound(value: Option<&str>) -> Result<Option<Timestamp>, ApiError> {
    match value {
        Some(s) if !s.is_empty() => datetime::parse_rfc3339(s)
            .or_else(|| datetime::parse_naive_utc(s))
            .map(Some)
            .ok_or_else(|| ApiError::bad_request(ERR_HISTORY_STREAM_BOUND, "invalid datetime")),
        _ => Ok(None),
    }
}

pub(crate) fn floor_to_minute(t: Timestamp) -> Timestamp {
    let secs = datetime::unix_secs(t);
    datetime::from_unix(secs - secs.rem_euclid(60), 0).unwrap_or(t)
}

pub(crate) fn coarse_bucket_start(t: Timestamp, interval: i32) -> Timestamp {
    let secs = datetime::unix_secs(t);
    let into_hour = secs.rem_euclid(3600);
    let intervals = (into_hour / 60) / i64::from(interval.max(1));
    datetime::from_unix(
        secs - into_hour + intervals * i64::from(interval.max(1)) * 60,
        0,
    )
    .unwrap_or(t)
}

pub(crate) fn plan_history_stream(
    earliest: Option<Timestamp>,
    latest: Option<Timestamp>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    interval: i32,
) -> Vec<(Timestamp, Timestamp)> {
    let (Some(earliest), Some(latest)) = (earliest, latest) else {
        return Vec::new();
    };
    // the aggregate's buckets are stamped on whole minutes: a raw edge in the middle of a minute
    // belongs to the bucket that starts at the minute
    let first = floor_to_minute(earliest);
    let lo = from.map_or(first, |f| f.max(first));
    let hi = to.map_or(latest, |t| t.min(latest));
    if lo > hi {
        return Vec::new();
    }
    let end = datetime::plus_minutes(floor_to_minute(hi), 1);
    let mut chunks = plan_history_chunks(coarse_bucket_start(lo, interval), end);
    if let Some(first_chunk) = chunks.first_mut() {
        first_chunk.0 = first_chunk.0.max(lo);
    }
    chunks
}

pub(crate) const ERR_HISTORY_STREAM_CHUNK: u64 = 0x000E0005;

pub(crate) const HISTORY_STREAM_CHUNK_ERROR: &str = "failed to read historical metrics";

pub(crate) fn history_stream_error_event() -> SseEvent {
    let body = serde_json::json!({
        "error": HISTORY_STREAM_CHUNK_ERROR,
        "code": format!("0x{:08X}", ERR_HISTORY_STREAM_CHUNK),
    });
    SseEvent::default().event("error").data(body.to_string())
}

pub(crate) async fn stream_historical_metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath((cluster_id, server_id)): AxumPath<(String, String)>,
    Query(params): Query<HistoricalMetricsStreamQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    // VEZHA-22 (QA-4): the Origin first, as on the four WebSocket upgrades.
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &params.token)
        .ok_or_else(|| ApiError::unauthorized(0x000E0001, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    let server_id_str = server_id.clone();
    let server_uuid = parse_uuid(&server_id)?;

    let interval = params.interval_minutes.clamp(1, 60);

    let biz_pool = &state.business_db;
    // VEZHA-33 S1 x VEZHA-22 (integration): the business connection is an EXCLUSIVE checkout, so it
    // is held only for the gate and goes back to the pool before the stream slot is taken and the
    // metrics queries run (it used to stay checked out until the handler returned).
    {
        let biz_guard = biz_pool.get().await?;
        let biz_client: &tokio_postgres::Client = &*biz_guard;
        require_server_cluster_admin_db(biz_client, Some(&cluster_id), server_uuid, &auth).await?;
    }
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots (see `stream_live_telemetry`).
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;

    // VEZHA-20: the optional window, read AFTER the gate (another cluster's path is refused like an
    // unknown server whatever the query says). An empty value is an absent one, as in
    // `historical-metrics`; a value that is no instant is a 400.
    let from_dt = parse_history_bound(params.from.as_deref())?;
    let to_dt = parse_history_bound(params.to.as_deref())?;

    let met_pool = state
        .metrics_db
        .as_ref()
        .ok_or_else(|| ApiError::internal(0x000E0003, "no metrics database"))?;
    let met_client = met_pool.get().await?;

    // The span of history to stream is the one `metrics-range` reports (the ONE shared query
    // `load_metrics_range`: the 1-minute aggregate the chunks read, extended by the freshest raw
    // samples), clamped by `from`/`to`. It used to be planned from the RAW samples (7 days), so
    // every day the range picker offers beyond that was never streamed.
    let (earliest, latest) = load_metrics_range(&met_client, &server_id_str)
        .await
        .map_err(|e| db_error("failed to query time range", e))?;

    // Split into 1-hour chunks from oldest to newest (empty if no data or an empty window)
    let chunks = plan_history_stream(earliest, latest, from_dt, to_dt, interval);
    let total_chunks = chunks.len();

    // Clone the pool for the async stream
    let met_pool_clone = met_pool.clone();
    let server_id_owned = server_id_str.clone();

    let s = stream::unfold(
        (
            0usize,
            chunks,
            met_pool_clone,
            server_id_owned,
            interval,
            total_chunks,
        ),
        move |(idx, chunks, pool, sid, interval, total)| async move {
            if idx > chunks.len() {
                return None;
            }
            // After processing all chunks, send the final done event. Its `chunk` is `idx ==
            // totalChunks`, the index one past the last data chunk, and it is kept as it is
            // (VEZHA-150): the history view reads `chunk` of data events only (progress =
            // (chunk + 1) / totalChunks) and ends on `done` without reading it, and a stream
            // with no data has `chunk` 0 of 0, which a "last index" could not express. A stream
            // that failed has no `done` at all: it ends with the error event.
            if idx == chunks.len() {
                let chunk = HistoricalMetricsStreamChunk {
                    chunk: idx,
                    total_chunks: total,
                    metrics: vec![],
                    done: true,
                };
                let event = SseEvent::default()
                    .json_data(&chunk)
                    .unwrap_or_else(|_| SseEvent::default().data("{\"done\":true}"));
                return Some((
                    Ok::<_, Infallible>(event),
                    (idx + 1, chunks, pool, sid, interval, total),
                ));
            }

            let (chunk_start, chunk_end) = chunks[idx];

            // Query the chunk data from the 1-minute continuous aggregate
            // (TASK-042-C). We use a helper block + explicit drop to ensure
            // the RwLockReadGuard is released before we move pool.
            let metrics: Vec<MetricBucket> = {
                let query_result = async {
                    let met_client = pool.get().await.map_err(|e| {
                        // the pool's own answer: a fixed text and code, no SQL, no parameter
                        error!(
                            chunk = idx,
                            total_chunks = total,
                            code = %format!("0x{:08X}", e.code),
                            "historical stream chunk: no metrics connection: {}",
                            e.message
                        );
                    })?;
                    met_client
                        .query(
                            "SELECT \
                                 date_trunc('hour', bucket, 'UTC') \
                                   + (EXTRACT(MINUTE FROM bucket AT TIME ZONE 'UTC')::int / $4) \
                                     * ($4 || ' minutes')::interval AS coarse, \
                                 metric_key, \
                                 SUM(avg_val * sample_count) \
                                     / NULLIF(SUM(sample_count), 0) AS avg_val, \
                                 MIN(min_val) AS min_val, \
                                 MAX(max_val) AS max_val \
                             FROM metric_samples_1m \
                             WHERE server_id = $1 \
                               AND bucket >= $2 AND bucket < $3 \
                             GROUP BY coarse, metric_key \
                             ORDER BY coarse ASC, metric_key ASC",
                            &[&sid, &chunk_start, &chunk_end, &interval],
                        )
                        .await
                        .map_err(|e| {
                            // the cause WITHOUT the parameters (VEZHA-182, VEZHA-239: never the
                            // Debug form, it carries the DETAIL); the client gets the fixed event
                            error!(
                                chunk = idx,
                                total_chunks = total,
                                error = %error_chain(&e),
                                "historical stream chunk query failed"
                            );
                        })
                }
                .await;
                match query_result {
                    Ok(rows) => rows
                        .iter()
                        .map(|row| MetricBucket {
                            bucket: to_rfc3339(row.get("coarse")),
                            metric_key: row.get("metric_key"),
                            avg: row.get("avg_val"),
                            min: row.get("min_val"),
                            max: row.get("max_val"),
                        })
                        .collect(),
                    // VEZHA-150: a chunk that cannot be read ENDS the stream with an error event.
                    // Before, it was sent as an empty chunk and the stream went on to `done`: a
                    // client drew a silent gap and could not tell it from an hour with no data.
                    // The index after the `done` slot is past the end of the stream (`idx >
                    // chunks.len()` above returns `None`), so nothing follows the error: no
                    // more chunks and no `done`, as for a stream the watchdog cut.
                    Err(()) => {
                        return Some((
                            Ok(history_stream_error_event()),
                            (chunks.len() + 1, chunks, pool, sid, interval, total),
                        ));
                    }
                }
            };

            let chunk = HistoricalMetricsStreamChunk {
                chunk: idx,
                total_chunks: total,
                metrics,
                done: false,
            };
            let event = SseEvent::default()
                .json_data(&chunk)
                .unwrap_or_else(|_| SseEvent::default().data("{}"));
            Some((Ok(event), (idx + 1, chunks, pool, sid, interval, total)))
        },
    );

    // VEZHA-220: the stream is authorised once, above, and used to run to the end of the history
    // for a member removed (or blocked, deleted, demoted) meanwhile. The same watchdog as the
    // live stream asks again every `WS_REAUTH_INTERVAL`. The watchdog is a future of the response
    // body, polled beside the stream by `take_until` (not spawned: it goes with the body when the
    // client leaves) and never per chunk, so a healthy long history is no slower. It uses the
    // gate this route used at its start: the Admin gate `require_server_cluster_admin_db`, whose decision
    // `SessionRecheck::AdminHistory` (`verify_server_admin_access_with`) repeats for every kind
    // of caller (pinned by `db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree`).
    // It is NOT `RemoteControl`: that one also asks the paused / licence gate of the tunnels'
    // upgrade (VEZHA-146), which this route never asked, so a history of a server without a
    // licence would be cut at the first tick.
    // When a tick decides the access is gone the stream simply ENDS, as the live stream does: the
    // chunk query in flight is dropped with it and no `done` event is sent, so a client can tell
    // a cut history from a finished one. A tick that cannot get an answer keeps the stream. The
    // ticks read the business pool; the chunks are read on the metrics pool, so a long history
    // never holds the connection a tick needs (and a stalled tick condemns nothing it holds).
    let user_id = auth.user_id;
    let watchdog = session_watchdog(
        state.clone(),
        user_id,
        SessionRecheck::AdminHistory {
            server_id: server_uuid,
            auth,
        },
    );
    Ok(Sse::new(hold_permit(s.take_until(watchdog), stream_permit))
        .keep_alive(KeepAlive::default()))
}
