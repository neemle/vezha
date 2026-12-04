// VEZHA-37: live telemetry, services and containers (slice H9).

use crate::*;
use vezha_application::{AgentDirectory, OnDemandFeature, TelemetryViewers};
use vezha_domain::access::cluster_role_rank;

// ───── Live telemetry, services, containers, terminal, VNC, docker-exec ─────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LiveTelemetryQuery {
    pub(crate) token: Option<String>,
    pub(crate) include_processes: Option<bool>,
    pub(crate) include_services: Option<bool>,
    pub(crate) include_containers: Option<bool>,
    pub(crate) include_web_stats: Option<bool>,
    pub(crate) include_stream_web: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct StreamingTokenQuery {
    pub(crate) token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TelemetryEventDto {
    pub(crate) seq: u64,
    pub(crate) timestamp: String,
    pub(crate) metrics: Vec<MetricPointDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_groups: Option<Vec<ProcessGroupDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_entries: Option<Vec<ProcessEntryDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) services: Option<Vec<ServiceInfoDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) containers: Option<Vec<ContainerInfoDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) web_stats: Option<Vec<WebStatsDto>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stream_web: Option<Vec<StreamWebDto>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StreamWebDto {
    pub(crate) server_type: String,
    pub(crate) container_key: String,
    pub(crate) container_name: String,
    pub(crate) format: String,
    pub(crate) requests_per_min: i64,
    pub(crate) status_2xx: i64,
    pub(crate) status_3xx: i64,
    pub(crate) status_4xx: i64,
    pub(crate) status_5xx: i64,
    pub(crate) error_rate_pct: f64,
    pub(crate) top_offenders: Vec<WebOffenderDto>,
    pub(crate) offender_count: i64,
    pub(crate) worst_error_rate_pct: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebOffenderDto {
    pub(crate) ip: String,
    pub(crate) count_4xx: i64,
    pub(crate) count_5xx: i64,
    pub(crate) total: i64,
    pub(crate) error_rate_pct: f64,
    pub(crate) last_seen: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MetricPointDto {
    pub(crate) key: String,
    pub(crate) labels: HashMap<String, String>,
    pub(crate) value: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessGroupDto {
    pub(crate) group_kind: String,
    pub(crate) group_id: String,
    pub(crate) labels: HashMap<String, String>,
    pub(crate) metrics: Vec<MetricPointDto>,
    pub(crate) is_watched: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessEntryDto {
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    pub(crate) name: String,
    pub(crate) exe: String,
    pub(crate) cmdline: String,
    pub(crate) status: String,
    pub(crate) user: String,
    pub(crate) cpu_pct: f64,
    pub(crate) rss_mib: f64,
    pub(crate) virt_mib: f64,
    pub(crate) read_bytes_sec: f64,
    pub(crate) write_bytes_sec: f64,
    pub(crate) start_time: u64,
    pub(crate) iowait_ticks: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceInfoDto {
    pub(crate) name: String,
    pub(crate) display_name: String,
    pub(crate) status: String,
    pub(crate) enabled: bool,
    pub(crate) description: String,
    pub(crate) is_agent: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContainerInfoDto {
    pub(crate) container_id: String,
    pub(crate) name: String,
    pub(crate) image: String,
    pub(crate) state: String,
    pub(crate) status: String,
    pub(crate) created: i64,
    pub(crate) stack_name: String,
    pub(crate) service_name: String,
    pub(crate) ports: Vec<ContainerPortDto>,
    pub(crate) cpu_pct: f64,
    pub(crate) memory_mib: f64,
    pub(crate) memory_limit_mib: f64,
    pub(crate) health_status: String,
    pub(crate) read_kib_s: f64,
    pub(crate) write_kib_s: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContainerPortDto {
    pub(crate) private_port: u32,
    pub(crate) public_port: u32,
    pub(crate) protocol: String,
    pub(crate) ip: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebStatsDto {
    pub(crate) server_type: String,
    pub(crate) vhost: String,
    pub(crate) requests_per_min: i64,
    pub(crate) status_2xx: i64,
    pub(crate) status_3xx: i64,
    pub(crate) status_4xx: i64,
    pub(crate) status_5xx: i64,
    pub(crate) avg_response_time_ms: f64,
    pub(crate) bytes_sent: i64,
    pub(crate) top_by_count: Vec<WebTopUrlDto>,
    pub(crate) top_by_time: Vec<WebTopUrlDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebTopUrlDto {
    pub(crate) path: String,
    pub(crate) count: i64,
    pub(crate) avg_time_ms: f64,
    pub(crate) bytes: i64,
    pub(crate) status: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandResultDto {
    pub(crate) success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ResizeCommand {
    pub(crate) action: String,
}

pub(crate) fn is_resize_json(data: &[u8]) -> bool {
    serde_json::from_slice::<ResizeCommand>(data)
        .map(|r| r.action == "resize")
        .unwrap_or(false)
}

// ───── SSE: Live Telemetry ─────

pub(crate) async fn stream_live_telemetry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ApiPath((path_cluster, server_id)): ApiPath<(String, Uuid)>,
    Query(query): Query<LiveTelemetryQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    // VEZHA-22 (QA-4): the Origin first, as on the four WebSocket upgrades (a missing header,
    // a non-browser client, stays allowed; a foreign origin is a 403 before the credential is read).
    require_allowed_ws_origin(&state, &headers)?;
    let token = extract_streaming_token(&headers, &query.token)
        .ok_or_else(|| ApiError::unauthorized(0x000E0004, "missing token"))?;
    let auth = require_user_from_token(&state, token).await?;
    require_server_in_path_cluster(&state, &path_cluster, server_id).await?;
    // Membership first (the answer of every server route), then, from the same ladder, whether
    // the caller's role may read full process command lines (VEZHA-215): see
    // `FULL_COMMAND_LINE_MIN_ROLE`.
    let sees_full_command_lines = caller_sees_full_command_lines(&state, server_id, &auth).await?;
    // VEZHA-22 (G): one of the user's `STREAM_MAX_PER_USER` slots, taken before anything is
    // registered; it rides in the response stream and is released when the stream is dropped.
    let stream_permit = state.abuse.acquire_stream(auth.user_id)?;
    let full_command_lines = Arc::new(AtomicBool::new(sees_full_command_lines));
    // what the stream reads of the agents and the viewer presence it registers: the ports of the agent directory (VEZHA-36 O6)
    let directory = state.ports.agent_directory.clone();
    let viewers = state.ports.telemetry_viewers.clone();
    let cache = state.ports.cache.clone();
    let incl_proc = query.include_processes.unwrap_or(false);
    let incl_svc = query.include_services.unwrap_or(false);
    let incl_ctr = query.include_containers.unwrap_or(false);
    let incl_ws = query.include_web_stats.unwrap_or(false);
    let incl_sw = query.include_stream_web.unwrap_or(false);

    // Register viewer presence for the on-demand collectors; the first viewer of a
    // feature makes the hub push the agent a config that switches it on, and the
    // last one leaving (the `ViewerGuard` below, dropped with the stream whatever
    // ends it: client disconnect, watchdog, or a response that is never polled)
    // switches it off again after a 5 s debounce. Stream Web and classic Web Stats
    // share the same agent-side collector switch (`CollectionFeature::WebStats`:
    // the agent runs the access-log tailer and the Stream Web collector behind it),
    // so `includeWebStats` and `includeStreamWeb` both register ONE "web_stats"
    // viewer (VEZHA-155; before it the hub did not know that name and ignored it).
    // The flags only decide whether the collector runs and which section is copied
    // into the event: who may read the stream is the membership check above, and
    // that is unchanged.
    let mut features: Vec<OnDemandFeature> = Vec::new();
    if incl_proc {
        features.push(OnDemandFeature::Processes);
    }
    if incl_svc {
        features.push(OnDemandFeature::Services);
    }
    if incl_ctr {
        features.push(OnDemandFeature::Containers);
    }
    if incl_ws || incl_sw {
        features.push(OnDemandFeature::WebStats);
    }
    // (the joins wait for the agents and the client can leave in the middle: `open_telemetry_stream` holds the guard BEFORE its first
    // await, so whatever ends this future, the viewers it joined are given back; VEZHA-36 O6b, F-1)
    let s = open_telemetry_stream(
        directory,
        viewers,
        cache,
        server_id,
        TelemetrySections {
            processes: incl_proc,
            services: incl_svc,
            containers: incl_ctr,
            web_stats: incl_ws,
            stream_web: incl_sw,
        },
        full_command_lines.clone(),
        features,
    )
    .await;
    // VEZHA-139: the stream is authorised once, here; the watchdog asks the membership
    // gate again every `WS_REAUTH_INTERVAL` (and the account status, as for the sockets).
    // When it decides the access is gone the stream simply ENDS (a plain close of the body,
    // no final event, as the WebSocket watchdog drops its socket without a close frame); the
    // viewer guard inside the stream is dropped with it. A tick that cannot get an answer
    // keeps the stream. A demotion does not end it (membership is all the stream needs), but
    // VEZHA-215: a stream that started with full command lines asks the role again at the
    // tick and drops to redacted lines when the caller is no longer an Admin (see
    // `SessionRecheck::ServerAccess`); a stream never goes the other way (a promotion shows at
    // the next stream).
    let user_id = auth.user_id;
    let watchdog = session_watchdog(
        state,
        user_id,
        SessionRecheck::ServerAccess {
            server_id,
            auth,
            full_command_lines: Some(full_command_lines),
        },
    );
    Ok(Sse::new(hold_permit(s.take_until(watchdog), stream_permit))
        .keep_alive(KeepAlive::default()))
}

/// The stream of an SSE response that keeps its [`abuse_limits::StreamPermit`] until the stream is
/// dropped (the client left, the watchdog ended it, or the response was never polled).
pub(crate) fn hold_permit<S>(
    stream: S,
    permit: abuse_limits::StreamPermit,
) -> impl futures_util::Stream<Item = S::Item>
where
    S: futures_util::Stream,
{
    stream.map(move |item| {
        let _held = &permit;
        item
    })
}

/// Guard that decrements viewer counts when dropped (SSE client disconnects).
///
/// It exists BEFORE the first join (VEZHA-36 O6b, F-1 of the O6 QA): [`ViewerGuard::new`] holds no feature, [`ViewerGuard::join`] joins
/// one and records it only when the join has returned (a join dropped in the middle is given back by the port itself, see
/// [`TelemetryViewers::viewer_joined`]), and there is no await between the return of a join and its record. So at every instant the
/// features of the guard are exactly the joins this caller holds, and whatever ends the caller (the stream dropped, the client gone
/// while a join waits, a timeout, a panic) gives them back.
pub(crate) struct ViewerGuard {
    pub(crate) viewers: Arc<dyn TelemetryViewers>,
    pub(crate) server_id: Uuid,
    pub(crate) features: Vec<OnDemandFeature>,
}

impl ViewerGuard {
    /// A guard that holds nothing yet.
    pub(crate) fn new(viewers: Arc<dyn TelemetryViewers>, server_id: Uuid) -> Self {
        ViewerGuard {
            viewers,
            server_id,
            features: Vec::new(),
        }
    }

    /// Joins `feature` as a viewer of the server; the guard holds it from the moment the join returns.
    pub(crate) async fn join(&mut self, feature: OnDemandFeature) {
        self.viewers.viewer_joined(self.server_id, feature).await;
        self.features.push(feature);
    }
}

impl Drop for ViewerGuard {
    fn drop(&mut self) {
        let viewers = self.viewers.clone();
        let server_id = self.server_id;
        let features = self.features.clone();
        tokio::spawn(async move {
            for f in features {
                viewers.viewer_left(server_id, f).await;
            }
        });
    }
}

/// The optional sections of a live-telemetry event the caller asked for (the `include*` query
/// flags).
#[derive(Clone, Copy)]
pub(crate) struct TelemetrySections {
    pub(crate) processes: bool,
    pub(crate) services: bool,
    pub(crate) containers: bool,
    pub(crate) web_stats: bool,
    pub(crate) stream_web: bool,
}

/// The role a caller needs to read the FULL command line of a host process on the
/// live-telemetry stream (VEZHA-215). A command line routinely carries credentials
/// (`--password=...`, tokens, connection strings), and the terminal, VNC, docker exec and
/// container-log routes already need Admin to reach the same kind of data, so the command
/// lines are held to that level: Owner, Admin and platform admin (rank <= 2, through the same
/// ladder as `verify_server_role`: grant holders count as Owner). Below it (Manager, Viewer) a
/// process still appears, with `cmdline` replaced by its executable path (see
/// `redacted_command_line`).
pub(crate) const FULL_COMMAND_LINE_MIN_ROLE: &str = "Admin";

/// Membership (an outsider gets the "No access to this server" answer of every server route,
/// an unknown server a 404), then whether the caller's effective role reaches
/// [`FULL_COMMAND_LINE_MIN_ROLE`]: `Ok(true)` for an Owner, an Admin, a platform admin and a
/// grant holder, `Ok(false)` for a Manager, a Viewer and a role the ladder does not know. The
/// same ladder, platform-admin and grant-holder rules as the container-logs gate
/// (`verify_server_container_logs_access`), asked through `server_role_allows` so that a
/// caller below the level is not refused but redacted.
pub(crate) async fn caller_sees_full_command_lines(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    let (_cluster_id, allowed) = server_role_allows(
        state,
        server_id,
        auth,
        cluster_role_rank(FULL_COMMAND_LINE_MIN_ROLE),
    )
    .await?;
    Ok(allowed)
}

/// Joins the viewers of `features` and builds the live-telemetry stream that owns them. The ONE place that does both, so that the guard
/// is in the future's own state before the first await: the joins wait for the agents (a push to a stuck agent waits for room), the
/// client can leave while they do, and the future is then dropped half way: the viewers joined so far are given back by the guard, the
/// one in flight by the port (VEZHA-36 O6b, F-1 of the O6 QA: before it the loop ran in the handler, the guard was built after it and a
/// drop in the middle kept every count it had taken, so the on-demand collector ran on the agent until the backend restarted).
pub(crate) async fn open_telemetry_stream(
    directory: Arc<dyn AgentDirectory>,
    viewers: Arc<dyn TelemetryViewers>,
    cache: crate::SharedCache,
    server_id: Uuid,
    sections: TelemetrySections,
    full_command_lines: Arc<AtomicBool>,
    features: Vec<OnDemandFeature>,
) -> impl futures_util::Stream<Item = Result<SseEvent, Infallible>> {
    let mut guard = ViewerGuard::new(viewers, server_id);
    for feature in features {
        guard.join(feature).await;
    }
    telemetry_event_stream(
        directory,
        guard,
        cache,
        server_id,
        sections,
        full_command_lines,
    )
}

/// The stream of events of one viewer; it owns the `guard` (the viewers it joined), which is dropped with it whatever ends it.
pub(crate) fn telemetry_event_stream(
    directory: Arc<dyn AgentDirectory>,
    guard: ViewerGuard,
    cache: crate::SharedCache,
    server_id: Uuid,
    sections: TelemetrySections,
    full_command_lines: Arc<AtomicBool>,
) -> impl futures_util::Stream<Item = Result<SseEvent, Infallible>> {
    let guard = Arc::new(guard);
    stream::unfold(
        (directory, cache, guard, full_command_lines),
        move |(directory, cache, guard, full_command_lines)| async move {
            tokio::time::sleep(StdDuration::from_secs(1)).await;
            // read at every event: the watchdog tick may have lowered it (VEZHA-215)
            let full = full_command_lines.load(AtomicOrdering::SeqCst);
            let event = build_sse_event(&*directory, &cache, server_id, sections, full).await;
            Some((Ok(event), (directory, cache, guard, full_command_lines)))
        },
    )
}

pub(crate) async fn build_sse_event(
    directory: &dyn AgentDirectory,
    cache: &crate::SharedCache,
    server_id: Uuid,
    sections: TelemetrySections,
    full_command_lines: bool,
) -> SseEvent {
    let Some(sample) = read_telemetry_sample(directory, cache, server_id).await else {
        return SseEvent::default().comment("no data");
    };
    let dto = build_telemetry_dto(&sample, sections, full_command_lines);
    let json = serde_json::to_string(&dto).unwrap_or_default();
    SseEvent::default().data(json)
}

/// The latest telemetry sample of a server, the ONE rule of the live stream and of the routes that read a sample (`get_telemetry_sample`):
/// the sample of the agent connected to THIS node first (the agent directory hands out its wire bytes, decoded here by the same decoder
/// as the cache's bytes), and only when this node holds none, the one an agent on another node left in the cache
/// ([`read_telemetry_from_redis`]: a miss reads as the empty sample, F-J of O2b). The hub's bytes are always a sample (it holds a decoded
/// one and the directory encodes it), so the `ok()` of the decode is never what turns a held sample into the cache's.
pub(crate) async fn read_telemetry_sample(
    directory: &dyn AgentDirectory,
    cache: &crate::SharedCache,
    server_id: Uuid,
) -> Option<proto::v1::TelemetrySample> {
    use prost::Message;
    let held = directory
        .latest_telemetry(server_id)
        .await
        .and_then(|bytes| proto::v1::TelemetrySample::decode(&bytes[..]).ok());
    match held {
        Some(sample) => Some(sample),
        None => read_telemetry_from_redis(cache, server_id).await,
    }
}

/// The longest the telemetry read of [`read_telemetry_from_redis`] may take (VEZHA-33 D2
/// QA-fix). The adapter has a backstop of the same length (2 s) since VEZHA-36 O2, and a Redis
/// that accepts and never answers would hold the caller for ever without one. A timeout answers
/// like an error of the command: no sample.
pub(crate) const TELEMETRY_REDIS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The latest sample of `server_id` in the cache, through the `CacheStore` port (VEZHA-36 O2b; the command is
/// `GET vezha:telemetry:{server}`, which the adapter owns). The port answers `None` for a MISS (the key is not there: F5 of `## VEZHA-36
/// O2 QA and TL review`), and **this call site maps it back to the EMPTY sample, as the code before O2b did** (a nil reply read as a
/// `Vec<u8>` was the empty vector, which decodes as the empty sample; F-J of `## VEZHA-36 O2b and O4b integration and fix batch`): a live
/// stream for a server with no sample anywhere sends the empty event again (`seq` 0, no metrics, the timestamp of now; the six live pages
/// of the frontend clear their lists on it), so clients see no difference. The adapter itself keeps its answer (the port's contract is
/// that a miss is `None`). An error, a value that is not a sample, a cache that is not configured and a read that does not answer within
/// [`TELEMETRY_REDIS_TIMEOUT`] are `None` as they were (an error is not a miss).
pub(crate) async fn read_telemetry_from_redis(
    cache: &crate::SharedCache,
    server_id: Uuid,
) -> Option<proto::v1::TelemetrySample> {
    use prost::Message;
    let stored = tokio::time::timeout(TELEMETRY_REDIS_TIMEOUT, cache.latest_telemetry(server_id))
        .await
        .ok()?
        .ok()?;
    // F-J: a miss is the empty value, which is the empty sample
    let bytes = stored.unwrap_or_default();
    proto::v1::TelemetrySample::decode(&bytes[..]).ok()
}

/// The event of one caller. `sample` is the hub's single shared sample and is never touched:
/// `full_command_lines` decides, per caller, whether the process entries are copied as they
/// are or with the command line redacted (VEZHA-215).
pub(crate) fn build_telemetry_dto(
    sample: &proto::v1::TelemetrySample,
    sections: TelemetrySections,
    full_command_lines: bool,
) -> TelemetryEventDto {
    let TelemetrySections {
        processes: include_processes,
        services: include_services,
        containers: include_containers,
        web_stats: include_web_stats,
        stream_web: include_stream_web,
    } = sections;
    let ts = sample
        .timestamp
        .as_ref()
        .and_then(|t| datetime::from_unix(t.seconds, t.nanos as u32))
        .map(to_rfc3339)
        .unwrap_or_else(|| to_rfc3339(datetime::now()));
    TelemetryEventDto {
        seq: sample.seq,
        timestamp: ts,
        metrics: sample.metrics.iter().map(convert_metric_point).collect(),
        // VEZHA-152: like every other optional section, the process sections are in the event
        // only when the stream asked for them (`includeProcesses`); before, both keys were in
        // every event and carried the sample's process data whatever the flag said. When asked
        // for, an empty sample section is still an empty array (the key answers the flag, not
        // the data).
        process_groups: if include_processes {
            Some(
                sample
                    .process_groups
                    .iter()
                    .map(convert_process_group)
                    .collect(),
            )
        } else {
            None
        },
        process_entries: if include_processes {
            Some(
                sample
                    .process_entries
                    .iter()
                    .map(|p| convert_process_entry(p, full_command_lines))
                    .collect(),
            )
        } else {
            None
        },
        services: if include_services {
            Some(sample.services.iter().map(convert_service_info).collect())
        } else {
            None
        },
        containers: if include_containers {
            Some(
                sample
                    .containers
                    .iter()
                    .map(convert_container_info)
                    .collect(),
            )
        } else {
            None
        },
        web_stats: if include_web_stats && !sample.web_stats.is_empty() {
            Some(
                sample
                    .web_stats
                    .iter()
                    .map(convert_web_stats_entry)
                    .collect(),
            )
        } else {
            None
        },
        stream_web: if include_stream_web && !sample.stream_web.is_empty() {
            Some(
                sample
                    .stream_web
                    .iter()
                    .map(convert_stream_web_entry)
                    .collect(),
            )
        } else {
            None
        },
    }
}

pub(crate) fn convert_stream_web_entry(e: &proto::v1::StreamWebEntry) -> StreamWebDto {
    StreamWebDto {
        server_type: e.server_type.clone(),
        container_key: e.container_key.clone(),
        container_name: e.container_name.clone(),
        format: e.format.clone(),
        requests_per_min: e.requests_per_min,
        status_2xx: e.status_2xx,
        status_3xx: e.status_3xx,
        status_4xx: e.status_4xx,
        status_5xx: e.status_5xx,
        error_rate_pct: e.error_rate_pct,
        top_offenders: e.top_offenders.iter().map(convert_web_offender).collect(),
        offender_count: e.offender_count,
        worst_error_rate_pct: e.worst_error_rate_pct,
    }
}

pub(crate) fn convert_web_offender(o: &proto::v1::WebOffenderIp) -> WebOffenderDto {
    WebOffenderDto {
        ip: o.ip.clone(),
        count_4xx: o.count_4xx,
        count_5xx: o.count_5xx,
        total: o.total,
        error_rate_pct: o.error_rate_pct,
        last_seen: o
            .last_seen
            .as_ref()
            .and_then(|t| datetime::from_unix(t.seconds, t.nanos as u32))
            .map(to_rfc3339),
    }
}

pub(crate) fn convert_metric_point(p: &proto::v1::MetricPoint) -> MetricPointDto {
    MetricPointDto {
        key: p.metric_key.clone(),
        labels: p.labels.clone(),
        value: p.value,
    }
}

pub(crate) fn convert_process_group(g: &proto::v1::ProcessGroupSample) -> ProcessGroupDto {
    ProcessGroupDto {
        group_kind: process_group_kind_str(g.group_kind),
        group_id: g.group_id.clone(),
        labels: g.labels.clone(),
        metrics: g.metrics.iter().map(convert_metric_point).collect(),
        is_watched: g.is_watched,
    }
}

pub(crate) fn process_group_kind_str(kind: i32) -> String {
    match kind {
        1 => "Exe",
        2 => "SystemdUnit",
        3 => "Docker",
        4 => "Podman",
        _ => "Unknown",
    }
    .to_string()
}

/// What a caller below [`FULL_COMMAND_LINE_MIN_ROLE`] sees as the command line of a process
/// (VEZHA-215): the executable path, or the process name when the agent could not read one
/// (kernel threads, a process of another user). The arguments are the part that carries
/// secrets; the executable is what the process list, its search and the favourites match on
/// anyway (the agent's favourite match is by executable). Redacted, not dropped: the field
/// keeps its place and its meaning "something to show and to search".
pub(crate) fn redacted_command_line(p: &proto::v1::ProcessEntry) -> String {
    if p.exe.is_empty() {
        p.name.clone()
    } else {
        p.exe.clone()
    }
}

pub(crate) fn convert_process_entry(
    p: &proto::v1::ProcessEntry,
    full_command_line: bool,
) -> ProcessEntryDto {
    ProcessEntryDto {
        pid: p.pid,
        ppid: p.ppid,
        name: p.name.clone(),
        exe: p.exe.clone(),
        cmdline: if full_command_line {
            p.cmdline.clone()
        } else {
            redacted_command_line(p)
        },
        status: p.status.clone(),
        user: p.user.clone(),
        cpu_pct: p.cpu_pct,
        rss_mib: p.rss_mib,
        virt_mib: p.virt_mib,
        read_bytes_sec: p.read_bytes_sec,
        write_bytes_sec: p.write_bytes_sec,
        start_time: p.start_time,
        iowait_ticks: p.iowait_ticks,
    }
}

pub(crate) fn convert_service_info(s: &proto::v1::ServiceInfo) -> ServiceInfoDto {
    ServiceInfoDto {
        name: s.name.clone(),
        display_name: s.display_name.clone(),
        status: s.status.clone(),
        enabled: s.enabled,
        description: s.description.clone(),
        is_agent: s.is_agent,
    }
}

pub(crate) fn convert_container_info(c: &proto::v1::ContainerInfo) -> ContainerInfoDto {
    ContainerInfoDto {
        container_id: c.container_id.clone(),
        name: c.name.clone(),
        image: c.image.clone(),
        state: container_state_str(c.state),
        status: c.status.clone(),
        created: c.created,
        stack_name: c.stack_name.clone(),
        service_name: c.service_name.clone(),
        ports: c.ports.iter().map(convert_container_port).collect(),
        cpu_pct: c.cpu_pct,
        memory_mib: c.memory_mib,
        memory_limit_mib: c.memory_limit_mib,
        health_status: c.health_status.clone(),
        read_kib_s: c.read_kib_s,
        write_kib_s: c.write_kib_s,
    }
}

pub(crate) fn container_state_str(state: i32) -> String {
    match state {
        1 => "running",
        2 => "exited",
        3 => "paused",
        4 => "restarting",
        5 => "created",
        6 => "removing",
        7 => "dead",
        _ => "unknown",
    }
    .to_string()
}

pub(crate) fn convert_container_port(p: &proto::v1::ContainerPort) -> ContainerPortDto {
    ContainerPortDto {
        private_port: p.private_port,
        public_port: p.public_port,
        protocol: p.protocol.clone(),
        ip: p.ip.clone(),
    }
}

pub(crate) fn convert_web_stats_entry(e: &proto::v1::WebStatsEntry) -> WebStatsDto {
    WebStatsDto {
        server_type: e.server_type.clone(),
        vhost: e.vhost.clone(),
        requests_per_min: e.requests_per_min,
        status_2xx: e.status_2xx,
        status_3xx: e.status_3xx,
        status_4xx: e.status_4xx,
        status_5xx: e.status_5xx,
        avg_response_time_ms: e.avg_response_time_ms,
        bytes_sent: e.bytes_sent,
        top_by_count: e.top_by_count.iter().map(convert_web_top_url).collect(),
        top_by_time: e.top_by_time.iter().map(convert_web_top_url).collect(),
    }
}

pub(crate) fn convert_web_top_url(u: &proto::v1::WebTopUrl) -> WebTopUrlDto {
    WebTopUrlDto {
        path: u.path.clone(),
        count: u.count,
        avg_time_ms: u.avg_time_ms,
        bytes: u.bytes,
        status: u.status,
    }
}
