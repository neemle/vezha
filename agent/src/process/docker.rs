use super::docker_input::{
    validate_container_action, validate_container_id, validate_log_tail, InvalidDockerInput,
};
use crate::grpc::proto::{ContainerPort, ContainerState};

pub(super) fn parse_container_state(info: &serde_json::Value) -> i32 {
    match info["State"]
        .as_str()
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "running" => ContainerState::Running as i32,
        "exited" => ContainerState::Exited as i32,
        "paused" => ContainerState::Paused as i32,
        "restarting" => ContainerState::Restarting as i32,
        "created" => ContainerState::Created as i32,
        "removing" => ContainerState::Removing as i32,
        "dead" => ContainerState::Dead as i32,
        _ => ContainerState::Unspecified as i32,
    }
}

pub(super) fn parse_ports(info: &serde_json::Value) -> Vec<ContainerPort> {
    info["Ports"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|p| ContainerPort {
                    private_port: p["PrivatePort"].as_u64().unwrap_or(0) as u32,
                    public_port: p["PublicPort"].as_u64().unwrap_or(0) as u32,
                    protocol: p["Type"]
                        .as_str()
                        .unwrap_or("tcp")
                        .to_string(),
                    ip: p["IP"].as_str().unwrap_or_default().to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn extract_health_status(info: &serde_json::Value) -> String {
    info["Status"]
        .as_str()
        .and_then(|s| {
            if s.contains("(healthy)") {
                Some("healthy".to_string())
            } else if s.contains("(unhealthy)") {
                Some("unhealthy".to_string())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// Execute a Docker container action (start, stop, restart) via socket API.
///
/// The id and the action are checked BEFORE any Docker path is built or a connection is
/// opened (VEZHA-196): the id comes from the backend, which has checked it too, but the agent
/// does not trust it. A `/`, `?` or `#` in it would add a path segment or a query to the API
/// URL (`web/json?x=` reads the container's environment, `web/pause?x=` turns a restart into
/// a pause) and hyper does not object.
pub async fn docker_action(
    id: &str,
    action: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    docker_action_at(docker_socket_path(), id, action).await
}

/// [`docker_action`] on a given socket (the tests serve a fake one).
pub(super) async fn docker_action_at(
    socket: &str,
    id: &str,
    action: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let path = container_action_path(id, action)?;
    docker_post(socket, &path).await
}

/// Get container logs via socket API.
///
/// Same rule as [`docker_action`]: the id and `tail` are checked before the path is built.
pub async fn docker_logs(
    id: &str,
    tail: u32,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    docker_logs_at(docker_socket_path(), id, tail).await
}

/// [`docker_logs`] on a given socket (the tests serve a fake one).
pub(crate) async fn docker_logs_at(
    socket: &str,
    id: &str,
    tail: u32,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let path = container_logs_path(id, tail)?;
    // The engine multiplexes the log of a container WITHOUT a TTY into 8-byte-framed chunks (VEZHA-208 E-CONT-5, QA
    // finding F-QA4-2): the text of the answer is the payloads, not the frames. Whether the container has a TTY is
    // `Config.Tty` of its inspect: one extra inspect (counted, capped at 1 MiB like every inspect, after the id was
    // validated); without it the first-byte rule decides, as in the poll.
    let tty = log_command_tty(socket, id).await;
    // within the call timeout, and only a 200 is log text (E-CONT-7, F-QA6-6 and F-QA6-8): the 501 of a log driver
    // that cannot be read is an error of the command, not a line of the log
    let (bytes, dropped) = within_call_timeout("log read", async {
        let resp = docker_get_response(socket, &path).await?;
        let resp = require_ok_log(id, resp).await?;
        collect_tail(resp.into_body(), LOG_READ_MAX).await
    })
    .await?;
    note_dropped_log_bytes(dropped, LOG_READ_MAX, &LOG_READS_TRUNCATED);
    if tty.is_none() {
        note_framing_guess(id, &bytes, &LOG_FRAMING_GUESSED, &LOG_FRAMING_NOTED);
    }
    let logs = log_text(&bytes, tty, dropped > 0);
    Ok(cap_log_output(logs, DOCKER_LOGS_MAX_OUTPUT_BYTES))
}

/// How many inspects the log command made to learn `Config.Tty` since the agent started (one per log command).
static LOG_COMMAND_INSPECTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The number of inspects the log command made since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_command_inspects() -> u64 {
    LOG_COMMAND_INSPECTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// `Config.Tty` of the container for the log command: one counted inspect; `None` when it did not answer.
async fn log_command_tty(socket: &str, id: &str) -> Option<bool> {
    LOG_COMMAND_INSPECTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    inspect_container_for(socket, id, InspectUse::LogCommand)
        .await
        .ok()
        .as_ref()
        .and_then(tty_of_inspect)
}

/// The text of a log answer: `bytes` as they are for a TTY container, the payloads of the frames for a container
/// without one ([`log_is_framed`]; bytes that are not UTF-8 become U+FFFD inside their own line, a character that a
/// frame boundary splits is whole again). `front_cut` says the answer is only the END of the log (its first bytes were
/// dropped at the read cap), so it may begin in the middle of a frame: the first frame boundary that tiles the rest
/// of the answer exactly is looked for ([`framed_start_after_cut`], bounded work); without one the answer is returned
/// as it is, headers included, as it used to be.
pub(crate) fn log_text(bytes: &[u8], tty: Option<bool>, front_cut: bool) -> String {
    if !log_is_framed(tty, bytes) {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let from = if front_cut {
        match framed_start_after_cut(bytes) {
            Some(at) => at,
            None => return String::from_utf8_lossy(bytes).into_owned(),
        }
    } else {
        0
    };
    String::from_utf8_lossy(&unframe(&bytes[from..])).into_owned()
}

/// The payloads of the whole frames of a multiplexed log stream, joined (a frame that the end of `bytes` cuts is not
/// in it): an 8-byte header (stream, three zeros, the size big-endian) and the payload, over and over.
pub(crate) fn unframe(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let size =
            u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        i += 8;
        if i + size > bytes.len() {
            break;
        }
        out.extend_from_slice(&bytes[i..i + size]);
        i += size;
    }
    out
}

/// How far into a front-cut answer the first frame header is looked for, and how many headers the whole search may
/// read: a frame is at most a few KB (the engine splits a line at 16 KiB), and a log the container fills with
/// header-looking bytes must not make the search quadratic.
const RESYNC_SCAN: usize = 64 * 1024;
const RESYNC_STEPS: usize = 200_000;

/// Where the frames of `bytes` begin when its front was cut off in the middle of the stream: the first offset (within
/// [`RESYNC_SCAN`]) from which header after header tiles `bytes` to its very end (the answer is complete at its end,
/// so a true boundary lands exactly on the end). `None` when there is none within the bounds.
pub(super) fn framed_start_after_cut(bytes: &[u8]) -> Option<usize> {
    let mut budget = RESYNC_STEPS;
    for start in 0..bytes.len().min(RESYNC_SCAN) {
        if !header_at(bytes, start) {
            continue;
        }
        if tiles_to_end(bytes, start, &mut budget) {
            return Some(start);
        }
        if budget == 0 {
            return None;
        }
    }
    None
}

/// Whether a frame header (stream 0, 1 or 2, three zeros) starts at `at` and all 8 bytes of it are there.
fn header_at(bytes: &[u8], at: usize) -> bool {
    bytes.len() >= at + 8 && bytes[at] <= 2 && bytes[at + 1..at + 4] == [0, 0, 0]
}

/// Whether frames from `at` end exactly at the end of `bytes`; every header read costs one step of `budget`.
fn tiles_to_end(bytes: &[u8], mut at: usize, budget: &mut usize) -> bool {
    loop {
        if at == bytes.len() {
            return true;
        }
        if !header_at(bytes, at) || *budget == 0 {
            return false;
        }
        *budget -= 1;
        let size = u32::from_be_bytes([bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]])
            as usize;
        match (at + 8).checked_add(size) {
            Some(end) if end <= bytes.len() => at = end,
            _ => return false,
        }
    }
}

/// The most bytes of a container log answer the agent puts in ONE `CommandResult` (VEZHA-148).
///
/// `tail` caps the NUMBER of lines (`MAX_LOG_TAIL`, 10 000), not their length, so 10 000 long
/// lines made an answer over 4 MiB: the backend's gRPC server refuses a message over 4 MiB and
/// ends the agent's whole stream for it (a log read took the agent offline). The answer is one
/// message (the log command has no chunk protocol), so it is cut here, to the MOST RECENT bytes,
/// at 3 MiB: under the 4 MiB limit of every backend, old and new, with room for the envelope,
/// and above the 2.67 MiB of the largest forensic chunk. A cut answer starts with a one-line
/// notice. The wire format is unchanged.
pub(super) const DOCKER_LOGS_MAX_OUTPUT_BYTES: usize = 3 * 1024 * 1024;

/// `text` unchanged when it is at most `max` bytes; otherwise a notice line followed by the end
/// of `text`, starting at a line boundary when there is one, `max` bytes in all at the most.
pub(super) fn cap_log_output(text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let notice = format!("[vezha-agent: log output cut to its most recent {max} bytes]\n");
    let keep = max.saturating_sub(notice.len());
    let mut start = text.len() - keep;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    // begin on a whole line when the kept part has a line break (and something after it)
    if let Some(newline) = text[start..].find('\n') {
        if start + newline + 1 < text.len() {
            start += newline + 1;
        }
    }
    format!("{notice}{}", &text[start..])
}

/// The Docker API path of a container action. Pure: no socket, no I/O.
fn container_action_path(id: &str, action: &str) -> Result<String, InvalidDockerInput> {
    let id = validate_container_id(id)?;
    let action = validate_container_action(action)?;
    Ok(format!("/containers/{id}/{action}"))
}

/// The Docker API path of a container log read. Pure: no socket, no I/O.
fn container_logs_path(id: &str, tail: u32) -> Result<String, InvalidDockerInput> {
    let id = validate_container_id(id)?;
    let tail = validate_log_tail(tail)?;
    Ok(format!(
        "/containers/{id}/logs?stdout=true&stderr=true&tail={tail}"
    ))
}

/// Prune unused Docker images via socket API.
pub async fn docker_image_prune(
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let socket = docker_socket_path();
    docker_post(socket, "/images/prune").await
}

pub(super) fn docker_socket_exists(path: &str) -> bool {
    if cfg!(windows) {
        // Named pipes (\\.\pipe\...) are not visible to Path::exists().
        // Always attempt connection; errors are handled by docker_get/docker_post.
        true
    } else {
        std::path::Path::new(path).exists()
    }
}

pub(crate) fn docker_socket_path() -> &'static str {
    static SOCKET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let path = SOCKET.get_or_init(|| {
        // Respect DOCKER_HOST env var on all platforms
        if let Ok(host) = std::env::var("DOCKER_HOST") {
            if let Some(p) = host.strip_prefix("unix://") {
                if std::path::Path::new(p).exists() {
                    return p.to_string();
                }
            }
            // Windows npipe:// format (e.g. npipe:////./pipe/docker_engine)
            if let Some(p) = host.strip_prefix("npipe://") {
                let pipe = p.replace('/', "\\");
                return pipe;
            }
        }

        if cfg!(target_os = "windows") {
            // Docker Desktop with WSL2 backend uses this pipe
            return r"\\.\pipe\dockerDesktopLinuxEngine".to_string();
        }

        // Podman rootless
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let podman = format!("{}/podman/podman.sock", xdg);
            if std::path::Path::new(&podman).exists() {
                return podman;
            }
        }
        // Podman rootful
        if std::path::Path::new("/run/podman/podman.sock").exists() {
            return "/run/podman/podman.sock".to_string();
        }
        // macOS Docker Desktop
        if let Ok(home) = std::env::var("HOME") {
            let desktop = format!("{}/.docker/run/docker.sock", home);
            if std::path::Path::new(&desktop).exists() {
                return desktop;
            }
        }
        // Docker default (Linux, or macOS symlink)
        "/var/run/docker.sock".to_string()
    });
    // SAFETY: OnceLock ensures the string lives for 'static
    unsafe { &*(path.as_str() as *const str) }
}

pub(super) async fn list_containers(
    socket: &str,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error + Send + Sync>> {
    let body = docker_get_answer(socket, "/containers/json").await?;
    let containers: Vec<serde_json::Value> = serde_json::from_str(&body)?;
    Ok(containers)
}

/// Public wrapper: list running containers. Used by log-source discovery
/// to find containerised nginx/apache/traefik instances whose access logs
/// are bind-mounted to the host.
pub async fn list_running_containers(
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error + Send + Sync>> {
    list_running_containers_at(docker_socket_path()).await
}

/// [`list_running_containers`] on a given socket (the Stream Web state keeps its own, the tests serve a fake one).
pub(crate) async fn list_running_containers_at(
    socket: &str,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error + Send + Sync>> {
    if !docker_socket_exists(socket) {
        return Ok(Vec::new());
    }
    list_containers(socket).await
}

/// The list of running containers for the Stream Web reconcile (VEZHA-208 E-CONT-8), with the engine's clock from the
/// `Date` header of the answer. Unlike [`list_running_containers_at`] it has NO shortcut for a socket that is not there:
/// a missing socket file is an error (F-QA7-4). `dockerd` removes its socket while it restarts, and a reconcile that read
/// that moment as "no containers" dropped every entry and every cursor; the caller keeps its state on an `Err`, as for a
/// refused connection or a timeout.
pub(crate) async fn list_engine_containers_at(
    socket: &str,
) -> Result<(Vec<serde_json::Value>, Option<i64>), Box<dyn std::error::Error + Send + Sync>> {
    let (_, body, engine_secs) =
        docker_get_dated_max(socket, "/containers/json", MAX_ENGINE_ANSWER).await?;
    let containers: Vec<serde_json::Value> = serde_json::from_str(&body)?;
    Ok((containers, engine_secs))
}

/// Public wrapper: inspect a container. The returned JSON carries the full
/// `Mounts` array — that is how we discover where an in-container log path
/// is exposed on the host filesystem.
///
/// An inspect is the description of ONE container (a few KB): an answer over [`MAX_OBJECT_ANSWER`]
/// (1 MiB) is an [`AnswerError::TooLarge`].
pub async fn inspect_container(
    id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    inspect_container_at(docker_socket_path(), id).await
}

/// [`inspect_container`] on a given socket (the tests serve a fake one).
pub(crate) async fn inspect_container_at(
    socket: &str,
    id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    inspect_container_for(socket, id, InspectUse::WebLogDiscovery).await
}

/// What the caller of an inspect does when the inspect is refused as over its cap (VEZHA-208 E-CONT-5, QA finding
/// F-QA4-4): the warning of the refusal says what happens to the container at THIS call site, and says it once per
/// container and call site.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum InspectUse {
    /// `webstats.rs`: the container is dropped from the web-log discovery.
    WebLogDiscovery,
    /// `streamweb.rs` (the discovery loop and the data collector): the container goes on as a stdout-only container.
    StreamWeb,
    /// The log command: the answer is laid out by the first byte.
    LogCommand,
}

impl InspectUse {
    fn tag(self) -> &'static str {
        match self {
            Self::WebLogDiscovery => "web-log-discovery",
            Self::StreamWeb => "stream-web",
            Self::LogCommand => "log-command",
        }
    }

    fn effect(self) -> &'static str {
        match self {
            Self::WebLogDiscovery => "so the container is skipped by the web-log discovery",
            Self::StreamWeb => "so the container goes on as a stdout-only container, without the bind-mount and logs-disabled checks, and its log layout is decided by the first byte",
            Self::LogCommand => "so the layout of the log answer is decided by the first byte",
        }
    }
}

/// [`inspect_container_at`] for a named use: the same call, and a refusal over the cap is warned about with what
/// `use_` does without the inspect.
pub(crate) async fn inspect_container_for(
    socket: &str,
    id: &str,
    use_: InspectUse,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let path = format!("/containers/{id}/json");
    let body = match docker_get_answer_max(socket, &path, MAX_OBJECT_ANSWER).await {
        Ok(body) => body,
        Err(e) => {
            // the cap refusing a REAL container (a wide published port range makes an inspect of 1 MiB) is not
            // a "debug" event: the callers go on without the inspect and without a word (VEZHA-208 E-CONT-4, QA
            // finding F-4)
            if let Some(AnswerError::TooLarge { max }) = e.downcast_ref::<AnswerError>() {
                note_refused_inspect_for(
                    id,
                    *max,
                    &INSPECTS_REFUSED,
                    &INSPECT_REFUSALS_WARNED,
                    use_,
                );
            }
            return Err(e);
        }
    };
    Ok(serde_json::from_str(&body)?)
}

/// How many inspects were refused as over [`MAX_OBJECT_ANSWER`] since the agent started (VEZHA-208 E-CONT-4, QA
/// finding F-4). Every refusal counts; the warning is logged once per container.
static INSPECTS_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The containers whose refused inspect was already logged (bounded: [`WARNED_INSPECTS_MAX`]).
static INSPECT_REFUSALS_WARNED: std::sync::LazyLock<WarnedSet> =
    std::sync::LazyLock::new(Default::default);

/// The ids of the containers that were warned about.
type WarnedSet = std::sync::Mutex<std::collections::HashSet<String>>;

/// How many container ids the "refused inspect" warning remembers; when the set is full a new id evicts a batch of
/// [`WARNED_EVICT_BATCH`] old ones (a host with more such containers than that gets a warning for some of them
/// again, which is still bounded by the discovery cycle).
pub(super) const WARNED_INSPECTS_MAX: usize = 1024;

/// How many ids a full set drops to make room (VEZHA-208 E-CONT-5, QA finding F-QA4-3).
const WARNED_EVICT_BATCH: usize = WARNED_INSPECTS_MAX / 8;

/// The number of inspects refused as over [`MAX_OBJECT_ANSWER`] since the agent started (also in the warning).
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn inspects_refused() -> u64 {
    INSPECTS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Counts a refused inspect on `counter` and logs it at WARN, naming the container, the first time `warned` sees
/// that container (the counters and the set are parameters so that the tests run on their own). Returns whether
/// it logged.
pub(super) fn note_refused_inspect_for(
    id: &str,
    max: usize,
    counter: &std::sync::atomic::AtomicU64,
    warned: &WarnedSet,
    use_: InspectUse,
) -> bool {
    let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    // once per container AND call site: the same container refused by two callers is two different consequences
    let first = remember_once(warned, &format!("{}/{id}", use_.tag()), WARNED_INSPECTS_MAX);
    if first {
        tracing::warn!(
            container = %id,
            cap_bytes = max,
            refused_inspects_total = total,
            "container inspect refused: the answer is over the cap, {}",
            use_.effect()
        );
    }
    first
}

/// [`note_refused_inspect_for`] for the web-log discovery (the tests of E-CONT-4 call it).
#[cfg(test)]
pub(super) fn note_refused_inspect(
    id: &str,
    max: usize,
    counter: &std::sync::atomic::AtomicU64,
    warned: &WarnedSet,
) -> bool {
    note_refused_inspect_for(id, max, counter, warned, InspectUse::WebLogDiscovery)
}

/// Whether `id` is new to `seen` (and now remembered), the set bounded by `limit` (VEZHA-208 E-CONT-5, QA finding
/// F-QA4-3). The membership is asked FIRST: an id that is in the set is never new, and a full set is touched only by
/// a new id, which makes room by dropping [`WARNED_EVICT_BATCH`] ids (the smallest ones: an arbitrary but
/// deterministic choice) before it is added. So "once per container" holds for exactly `limit` containers (it used
/// to hold for one less: a full set was cleared before the question, so at `limit` containers every one of them was
/// new in every cycle). A poisoned lock does not turn the note off.
fn remember_once(seen: &WarnedSet, id: &str, limit: usize) -> bool {
    let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
    if seen.contains(id) {
        return false;
    }
    if seen.len() >= limit {
        let mut ids: Vec<String> = seen.iter().cloned().collect();
        ids.sort_unstable();
        for old in ids.into_iter().take(WARNED_EVICT_BATCH.max(1)) {
            seen.remove(&old);
        }
    }
    seen.insert(id.to_string())
}

/// The container's own statement of whether it was started with a TTY: `Config.Tty` of the inspect (VEZHA-208
/// E-CONT-5). `None` when the inspect has no such boolean (nothing is guessed from a missing or odd value).
pub(crate) fn tty_of_inspect(inspect: &serde_json::Value) -> Option<bool> {
    inspect["Config"]["Tty"].as_bool()
}

/// Whether the log answer `bytes` is the 8-byte-framed (multiplexed) stream, and not the plain text of a TTY
/// container (VEZHA-208 E-CONT-5). The authority is the container's `Config.Tty` (`tty`): the engine multiplexes
/// when the container has NO TTY and only then, whatever the first byte of the log is (a TTY log that starts with a
/// line break, an ANSI escape or a non-ASCII character looks like a frame header to the first-byte rule, and a
/// framed log whose first header happens to be printable looks like text). With no `Config.Tty` (the inspect was
/// unavailable, over its cap, or failed) the first-byte rule decides: [`looks_framed`].
pub(crate) fn log_is_framed(tty: Option<bool>, bytes: &[u8]) -> bool {
    match tty {
        Some(tty) => !tty,
        None => looks_framed(bytes),
    }
}

/// How many log reads were laid out by the first-byte rule because the container's `Config.Tty` was not known.
static LOG_FRAMING_GUESSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The containers whose fallback to the first-byte rule was already logged (bounded: [`WARNED_INSPECTS_MAX`]).
static LOG_FRAMING_NOTED: std::sync::LazyLock<WarnedSet> =
    std::sync::LazyLock::new(Default::default);

/// The number of log reads that were laid out by the first-byte rule since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_framing_guessed() -> u64 {
    LOG_FRAMING_GUESSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// A log read of `id` whose `Config.Tty` is not known: counts it on `counter` and, the first time `noted` sees the
/// container, logs at WARN which way the first-byte rule decided (the counter and the set are parameters so that
/// the tests run on their own). Returns whether it logged. An empty answer decides nothing and is not noted.
pub(super) fn note_framing_guess(
    id: &str,
    bytes: &[u8],
    counter: &std::sync::atomic::AtomicU64,
    noted: &WarnedSet,
) -> bool {
    let Some(first_byte) = bytes.first().copied() else {
        return false;
    };
    let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !remember_once(noted, id, WARNED_INSPECTS_MAX) {
        return false;
    }
    tracing::warn!(
        container = %id,
        framed = looks_framed(bytes),
        first_byte,
        guessed_reads_total = total,
        "container log layout decided by the first byte: the container's Config.Tty is not known (its inspect was unavailable), so a TTY log that starts with a line break, an escape or a non-ASCII character may be misread"
    );
    true
}

/// The start of the marker line that an answer cut at the cap ends with (`finish_prefix_for`). It is the agent's own
/// line, with no engine stamp: the Stream Web cursor passes it on as it is (VEZHA-208 E-CONT-6).
pub(crate) const LOG_CUT_MARKER_PREFIX: &str = "[vezha-agent: log read cut at ";

/// How many polls had lines and none of them carried an engine stamp (the cursor fell back to the time of the read).
static LOG_UNSTAMPED_POLLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The containers whose stamp-less answer was already logged (bounded: [`WARNED_INSPECTS_MAX`]).
static LOG_UNSTAMPED_NOTED: std::sync::LazyLock<WarnedSet> =
    std::sync::LazyLock::new(Default::default);

/// The number of polls whose answer had lines and no engine stamp on any of them since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_unstamped_polls() -> u64 {
    LOG_UNSTAMPED_POLLS.load(std::sync::atomic::Ordering::Relaxed)
}

/// A poll of `id` whose answer had lines and no stamp on any of them although `timestamps=true` was asked
/// (VEZHA-208 E-CONT-6): counts it on `counter` and, the first time `noted` sees the container, logs at WARN what the
/// poll does instead. Returns whether it logged (the counter and the set are parameters so the tests run on their own).
pub(crate) fn note_unstamped_poll(
    id: &str,
    lines: usize,
    counter: &std::sync::atomic::AtomicU64,
    noted: &WarnedSet,
) -> bool {
    let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !remember_once(noted, id, WARNED_INSPECTS_MAX) {
        return false;
    }
    tracing::warn!(
        container = %id,
        lines,
        unstamped_polls_total = total,
        "container log lines carry no engine timestamp although timestamps were asked for: the poll falls back to the time of the read as its cursor, so a line written in the boundary second may be counted twice"
    );
    true
}

/// [`note_unstamped_poll`] on the process-wide counter and set.
pub(crate) fn note_unstamped_poll_of(id: &str, lines: usize) -> bool {
    note_unstamped_poll(id, lines, &LOG_UNSTAMPED_POLLS, &LOG_UNSTAMPED_NOTED)
}

/// Fetch stdout+stderr log output for a container since
/// `since_unix` (inclusive) on `socket`. Used by the Stream Web collector which
/// polls every 60 s rather than holding a persistent stream. `tty` is the container's `Config.Tty` (from its
/// inspect; `None` when it is not known): it says how the answer is laid out, see [`log_is_framed`]. The body
/// is returned as received, as BYTES (VEZHA-208 E-CONT-4, QA finding F20): callers are responsible for
/// demultiplexing the 8-byte Docker frame headers (see `streamweb::demux_docker_log_stream`). It is not text
/// until the frames are cut out of it: the size field of a frame header is a binary number, and every size with a
/// byte over 0x7f (a line of 128 to 255 bytes: 0x80..0xff in the low byte) is not valid UTF-8, so a lossy
/// conversion of the body replaced it with U+FFFD and put every frame after it out of step.
///
/// The read is capped at [`LOG_READ_MAX`] (8 MiB; VEZHA-208 E-CONT-3, QA finding F15): the log is what a
/// CONTAINER writes, so a workload on the host can make this poll's answer as large as it likes. The FIRST
/// 8 MiB are kept (whole frames, so the demux still reads them), the rest is not read, and the answer ends
/// with a marker line (a stderr frame, or a line in TTY mode) so the collected data shows the cut.
/// [`log_reads_truncated`] counts the cuts.
#[cfg(all(test, unix))]
pub(crate) async fn fetch_logs_since_for(
    socket: &str,
    id: &str,
    since_unix: i64,
    tty: Option<bool>,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(fetch_log_piece(socket, id, (since_unix, 0), tty)
        .await?
        .bytes)
}

/// One read of the log of a container: what [`fetch_log_piece`] gets from the engine.
pub(crate) struct LogPiece {
    /// The answer as [`fetch_logs_since_for`] returns it (frames or plain text, the marker line when it was cut).
    pub(crate) bytes: Vec<u8>,
    /// The read stopped at [`LOG_READ_MAX`]: the log goes on after the last line of `bytes` (the next piece asks from
    /// there).
    pub(crate) cut: bool,
    /// The engine's own clock when it answered, whole seconds since the epoch: its `Date` header (every answer of the
    /// engine carries one). `None` when the header is missing or not an HTTP date.
    pub(crate) engine_secs: Option<i64>,
}

/// The `since` the engine is asked for: `secs` alone, or `secs.nanos` (nine digits) when `nanos` is not 0. The real
/// engine reads the fraction exactly and inclusively (measured on Docker 29.10.1: `since=<the stamp of a line>` returns
/// that line and the later ones, one nanosecond more leaves it out).
pub(crate) fn format_since(since: (i64, u32)) -> String {
    match since {
        (secs, 0) => secs.to_string(),
        (secs, nanos) => format!("{secs}.{nanos:09}"),
    }
}

/// [`fetch_logs_since_for`] with the `since` of the nanosecond and the facts the poll needs besides the bytes: whether
/// the read was cut and what the engine's clock said (VEZHA-208 E-CONT-7). The call is within [`ENGINE_CALL_TIMEOUT`]
/// and the answer must be a 200: any other status (the 501 of a log driver that cannot be read) is an
/// [`AnswerError::Refused`], counted ([`log_reads_refused`]) and logged once per container, never log text.
pub(crate) async fn fetch_log_piece(
    socket: &str,
    id: &str,
    since: (i64, u32),
    tty: Option<bool>,
) -> Result<LogPiece, Box<dyn std::error::Error + Send + Sync>> {
    within_call_timeout("log read", fetch_log_piece_inner(socket, id, since, tty)).await
}

async fn fetch_log_piece_inner(
    socket: &str,
    id: &str,
    since: (i64, u32),
    tty: Option<bool>,
) -> Result<LogPiece, BoxError> {
    // No `tail`: the window is `since` and the read is capped at LOG_READ_MAX. The poll used to ask for `tail=0`, which
    // the REAL engine answers with NO lines at all (Docker 29.9.3: 0 bytes against 20 800 for the same 100-line log
    // without it): the Stream Web poll never returned a line there (VEZHA-208 E-CONT-5, QA finding F-QA4-1).
    // `timestamps=true` (VEZHA-208 E-CONT-6): every line of the answer starts with the engine's own stamp
    // (`2006-01-02T15:04:05.999999999Z `), which is what the poll's cursor is made of: `since` is inclusive by the
    // second and a cursor at the time of the read counted the lines of the boundary second twice. The caller cuts the
    // stamp off again (`streamweb_cursor`); the stamps are 31 bytes a line against the 8 MiB cap.
    let path = format!(
        "/containers/{id}/logs?stdout=true&stderr=true&since={}&timestamps=true",
        format_since(since)
    );
    let resp = docker_get_response(socket, &path).await?;
    let engine_secs = engine_date_secs(resp.headers());
    let resp = require_ok_log(id, resp).await?;
    let (bytes, cut) = collect_prefix(resp.into_body(), LOG_READ_MAX).await?;
    if tty.is_none() {
        note_framing_guess(id, &bytes, &LOG_FRAMING_GUESSED, &LOG_FRAMING_NOTED);
    }
    Ok(LogPiece {
        bytes: finish_prefix_for(bytes, cut, LOG_READ_MAX, &LOG_READS_TRUNCATED, tty),
        cut,
        engine_secs,
    })
}

/// How many log reads were refused with a status other than 200 since the agent started.
static LOG_READS_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The containers whose refused log read was already logged (bounded: [`WARNED_INSPECTS_MAX`]).
static LOG_REFUSED_NOTED: std::sync::LazyLock<WarnedSet> =
    std::sync::LazyLock::new(Default::default);

/// The number of log reads (the poll's and the log command's) the engine answered with a status other than 200 since
/// the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_reads_refused() -> u64 {
    LOG_READS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// A refused log read of `id` (VEZHA-208 E-CONT-7, F-QA6-8): counts it on `counter` and, the first time `noted` sees
/// the container, logs at WARN what the engine said. Returns whether it logged (the counter and the set are parameters
/// so the tests run on their own).
pub(crate) fn note_refused_log(
    id: &str,
    status: u16,
    message: &str,
    counter: &std::sync::atomic::AtomicU64,
    noted: &WarnedSet,
) -> bool {
    let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !remember_once(noted, id, WARNED_INSPECTS_MAX) {
        return false;
    }
    tracing::warn!(
        container = %id,
        status,
        message,
        refused_reads_total = total,
        "the engine refused to give the log of this container: its answer is not log text and is not read as such (a log driver that cannot be read, `none` or a remote one, answers 501)"
    );
    true
}

/// `resp` itself when its status is 200; else an [`AnswerError::Refused`] made of the status and the start of the
/// body (an error message of the engine, 512 bytes at the most), counted and logged once per container. The body of a
/// refused answer is never handed on as log text.
async fn require_ok_log(
    id: &str,
    resp: hyper::Response<hyper::body::Incoming>,
) -> Result<hyper::Response<hyper::body::Incoming>, BoxError> {
    if resp.status() == hyper::StatusCode::OK {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let message = match collect_prefix(resp.into_body(), 512).await {
        Ok((bytes, _)) => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_string))
                .unwrap_or_else(|| text.trim().to_string())
        }
        Err(_) => String::new(),
    };
    note_refused_log(id, status, &message, &LOG_READS_REFUSED, &LOG_REFUSED_NOTED);
    Err(AnswerError::Refused { status, message }.into())
}

/// The engine's clock from the `Date` header of its answer: whole seconds since the epoch. Go's HTTP server writes
/// `Mon, 02 Jan 2006 15:04:05 GMT` on every answer (measured on Docker 29.10.1); a proxy may write another of the three
/// HTTP date forms ([`parse_http_date`]); `None` for a missing header or text that is not an HTTP date.
pub(crate) fn engine_date_secs(headers: &hyper::HeaderMap) -> Option<i64> {
    parse_http_date(headers.get(hyper::header::DATE)?.to_str().ok()?)
}

/// An HTTP date as seconds since the epoch, in any of the three forms RFC 9110 (7.2 of RFC 7231) names: the IMF-fixdate
/// (`Sun, 06 Nov 1994 08:49:37 GMT`, the one Go writes), the obsolete RFC 850 form (`Sunday, 06-Nov-94 08:49:37 GMT`, two
/// digits of year, see below) and asctime (`Sun Nov  6 08:49:37 1994`, no zone: UTC). The weekday is not checked; the year
/// must be 2000 to 2999 (an engine whose clock says otherwise is read as having no clock). A zone other than `GMT`,
/// fractional seconds, lower case and anything else is not an HTTP date (VEZHA-208 E-CONT-8, F-QA7-5: E-CONT-7 read the
/// IMF-fixdate only). The agent's own clock is the "now" of the two-digit year, see [`parse_http_date_at`].
///
/// Since E-CONT-9 (F-QA8-5) the reader is as strict as the RFC where a wrong reading would put the engine's clock off: every
/// number is plain digits (no sign: `+5` is not a day or a year), a date that does not exist (`31 Feb`, `29 Feb` of a year
/// that is not a leap year, `31 Apr`) is not a date, and the hour is `00` to `23` (`24:00:00` is refused).
pub(crate) fn parse_http_date(text: &str) -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    parse_http_date_at(text, now)
}

/// [`parse_http_date`] with the agent's clock given (`now_secs`, seconds since the epoch): what the two-digit year of the
/// RFC 850 form is read against. RFC 9110 (5.6.7): "a timestamp that appears to be more than 50 years in the future" is read
/// as "the most recent year in the past that had the same last two digits", so with `now` in 2026 the year `76` is 2076 and
/// `77` is 1977, which is before the range of this reader: no clock (an engine does not write such a date; a year that far
/// ahead is more likely a century that is wrong than a clock that is). E-CONT-8 read every two-digit year as 20yy.
pub(crate) fn parse_http_date_at(text: &str, now_secs: i64) -> Option<i64> {
    /// Plain ASCII digits only, `min` to `max` of them (`i64::from_str` also takes a leading `+`).
    fn digits(text: &str, min: usize, max: usize) -> Option<i64> {
        if text.len() < min || text.len() > max || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    }
    let text = text.trim();
    // (day, month, year, is the year two digits, time)
    let (day, month, year, two_digits, time) = match text.split_once(", ") {
        Some((_weekday, rest)) => {
            let mut parts = rest.split(' ');
            let first = parts.next()?;
            if first.contains('-') {
                // RFC 850: `06-Nov-94 08:49:37 GMT`
                let mut date = first.split('-');
                let (day, month, yy) = (date.next()?, date.next()?, date.next()?);
                if date.next().is_some() {
                    return None;
                }
                let time = parts.next()?;
                if parts.next()? != "GMT" || parts.next().is_some() {
                    return None;
                }
                (day, month, yy, true, time)
            } else {
                // IMF-fixdate: `06 Nov 1994 08:49:37 GMT`
                let month = parts.next()?;
                let year = parts.next()?;
                let time = parts.next()?;
                if parts.next()? != "GMT" || parts.next().is_some() {
                    return None;
                }
                (first, month, year, false, time)
            }
        }
        None => {
            // asctime: `Sun Nov  6 08:49:37 1994` (the day is padded with a space, so any run of spaces separates)
            let mut parts = text.split_whitespace();
            let _weekday = parts.next()?;
            let (month, day, time) = (parts.next()?, parts.next()?, parts.next()?);
            let year = parts.next()?;
            if parts.next().is_some() {
                return None;
            }
            (day, month, year, false, time)
        }
    };
    let day = digits(day, 1, 2)?;
    let month: i64 = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == month)? as i64
        + 1;
    let mut hms = time.split(':');
    let (h, m, s) = (
        digits(hms.next()?, 2, 2)?,
        digits(hms.next()?, 2, 2)?,
        digits(hms.next()?, 2, 2)?,
    );
    if hms.next().is_some() || h >= 24 || m >= 60 || s > 60 {
        return None;
    }
    let year = if two_digits {
        // RFC 9110: more than 50 years ahead of now (the same month, day and time, 50 years on) is the century before
        let candidate = 2000 + digits(year, 2, 2)?;
        if (candidate - 50, month, day, h, m, s) > civil_from_secs(now_secs) {
            candidate - 100
        } else {
            candidate
        }
    } else {
        digits(year, 4, 4)?
    };
    if !(2000..3000).contains(&year) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + s)
}

/// The days a month of a year has (`month` 1 to 12).
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm; no check of the date).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date and time (UTC) of `secs` since the epoch: year, month, day, hour, minute, second.
fn civil_from_secs(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Whether `e`, the error of a call to the engine, is the call timeout ([`AnswerError::TimedOut`], VEZHA-208 E-CONT-9): the
/// Stream Web poll puts a container whose log read timed out at the end of the order of the next poll.
pub(crate) fn is_call_timeout(e: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    matches!(
        e.downcast_ref::<AnswerError>(),
        Some(AnswerError::TimedOut { .. })
    )
}

/// [`fetch_logs_since_for`] with no `Config.Tty` (the first-byte rule decides); the tests of E-CONT-3 and
/// E-CONT-4 read the poll through it on a fake socket (unix only, like those tests).
#[cfg(all(test, unix))]
pub(super) async fn fetch_logs_since_at(
    socket: &str,
    id: &str,
    since_unix: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    fetch_logs_since_for(socket, id, since_unix, None).await
}

pub(super) fn container_name(info: &serde_json::Value) -> String {
    info["Names"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or_else(|| {
            info["Id"]
                .as_str()
                .unwrap_or("unknown")
                .chars()
                .take(12)
                .collect()
        })
}

pub(super) fn online_cpus(cpu_stats: &serde_json::Value) -> u64 {
    cpu_stats["online_cpus"]
        .as_u64()
        .filter(|&n| n > 0)
        .or_else(|| {
            cpu_stats["cpu_usage"]["percpu_usage"]
                .as_array()
                .map(|a| a.len() as u64)
        })
        .unwrap_or(1)
}

pub(super) fn compute_blkio(stats: &serde_json::Value) -> (f64, f64) {
    let entries = stats["blkio_stats"]["io_service_bytes_recursive"]
        .as_array();
    let (mut read_bytes, mut write_bytes) = (0u64, 0u64);
    if let Some(arr) = entries {
        for entry in arr {
            match entry["op"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .as_str()
            {
                "read" => {
                    read_bytes += entry["value"].as_u64().unwrap_or(0);
                }
                "write" => {
                    write_bytes += entry["value"].as_u64().unwrap_or(0);
                }
                _ => {}
            }
        }
    }
    (read_bytes as f64 / 1024.0, write_bytes as f64 / 1024.0)
}

#[cfg(unix)]
async fn docker_post(
    socket: &str,
    path: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    use http_body_util::{BodyExt, Empty};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("Docker socket connection error: {}", e);
        }
    });
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    let text = String::from_utf8_lossy(&body).into_owned();
    if status.is_success() || status.as_u16() == 304 {
        Ok(text)
    } else {
        Err(format!("Docker API error {}: {}", status, text).into())
    }
}

#[cfg(windows)]
async fn docker_post(
    socket: &str,
    path: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    use http_body_util::{BodyExt, Empty};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::net::windows::named_pipe::ClientOptions;

    let pipe = ClientOptions::new().open(socket)?;
    let io = TokioIo::new(pipe);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("Docker pipe connection error: {}", e);
        }
    });
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    let text = String::from_utf8_lossy(&body).into_owned();
    if status.is_success() || status.as_u16() == 304 {
        Ok(text)
    } else {
        Err(format!("Docker API error {}: {}", status, text).into())
    }
}

/// The error of a read of an answer of the engine, as a class the caller can tell apart (VEZHA-208 E-CONT-3, QA
/// finding F14). Reached through `downcast_ref::<AnswerError>()` on the boxed error of the read functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AnswerError {
    /// The answer is over the cap of this read (`max` bytes): refused from its Content-Length, or cut while read.
    TooLarge { max: usize },
    /// The connection or the body failed before the answer was whole.
    BrokeOff(String),
    /// The engine did not answer a call in the time it is given ([`ENGINE_CALL_TIMEOUT`]): the call is dropped
    /// (VEZHA-208 E-CONT-7, F-QA6-6).
    TimedOut { what: &'static str, secs: u64 },
    /// A log read answered with a status other than 200 (the 501 of a log driver that cannot be read, a 404, a 500):
    /// its body is an error message, never log text (VEZHA-208 E-CONT-7, F-QA6-8). `message` is the start of that body.
    Refused { status: u16, message: String },
}

impl std::fmt::Display for AnswerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { max } => write!(f, "the answer of the engine is over {max} bytes"),
            Self::BrokeOff(why) => write!(f, "the answer of the engine broke off: {why}"),
            Self::TimedOut { what, secs } => {
                write!(f, "the engine did not answer the {what} in {secs} s")
            }
            Self::Refused { status, message } => {
                write!(f, "Docker API error {status}: {message}")
            }
        }
    }
}

impl std::error::Error for AnswerError {}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Sends a GET to the engine and hands back the response, its body NOT yet read: the callers read it in the way
/// their answer needs (capped as text, or a tail or a prefix of a log). On Windows the pipe is opened with the retry
/// while it is busy ([`open_pipe`]).
///
/// A call that is given up (a timeout, a cut read) drops its request and its body, and hyper closes the connection
/// of a request that is dropped: the task of the connection ends with the call and no socket is left for an engine
/// that never closes (`a_call_given_up_on_closes_its_connection` pins it: E-CONT-7 first ended the task by hand,
/// and the planted removal of that code was not caught because the engine saw the close all the same).
async fn docker_get_response(
    socket: &str,
    path: &str,
) -> Result<hyper::Response<hyper::body::Incoming>, BoxError> {
    use http_body_util::Empty;
    use hyper::Request;
    use hyper_util::rt::TokioIo;

    #[cfg(unix)]
    let io = TokioIo::new(tokio::net::UnixStream::connect(socket).await?);
    #[cfg(windows)]
    let io = TokioIo::new(open_pipe(socket).await?);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("Docker connection error: {}", e);
        }
    });
    let req = Request::builder()
        .uri(path)
        .header("Host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    Ok(sender.send_request(req).await?)
}

/// A GET that hands back the status with the body (a plain read of the body keeps only the body and so reads
/// the error answer of the engine, a JSON `{"message": ...}`, as if it were the answer). The container sweep
/// (`container_sweep.rs`) needs to tell the two apart. The body is capped at `max` bytes ([`MAX_ENGINE_ANSWER`] for
/// a list, [`MAX_OBJECT_ANSWER`] for the stats of ONE container): an answer over it is an [`AnswerError::TooLarge`].
pub(super) async fn docker_get_status_max(
    socket: &str,
    path: &str,
    max: usize,
) -> Result<(hyper::StatusCode, String), BoxError> {
    let (status, body, _) = docker_get_dated_max(socket, path, max).await?;
    Ok((status, body))
}

/// [`docker_get_status_max`] that also hands back the engine's clock from the `Date` header of the answer (VEZHA-208
/// E-CONT-8, F-QA7-5): the poll takes it from the answer of the list when a log answer has none.
pub(super) async fn docker_get_dated_max(
    socket: &str,
    path: &str,
    max: usize,
) -> Result<(hyper::StatusCode, String, Option<i64>), BoxError> {
    within_call_timeout("request", async {
        let resp = docker_get_response(socket, path).await?;
        let status = resp.status();
        let engine_secs = engine_date_secs(resp.headers());
        let body = read_capped(resp.into_body(), max).await?;
        Ok((status, body, engine_secs))
    })
    .await
}

/// The longest ONE call to the engine may take, from the connection to the last byte of the answer (VEZHA-208
/// E-CONT-7, QA finding F-QA6-6). The Stream Web collector and the log command used to wait for ever on an engine, a
/// proxy or a log driver that accepts a connection and never answers, and the collector thread (a `block_on`, which
/// looks at its `running` flag only between cycles) went with it. 30 s is far over an answer a healthy engine gives
/// (a list or an inspect: milliseconds; a log read capped at 8 MiB: well under a second on a socket) and well under
/// the cadence of the poll (60 s), so a hung call costs a poll a fraction of a cycle. Every call of the poll
/// (the list, the inspect, the log read) and of the log command has it; container ACTIONS (`docker_post`: a stop
/// waits for the container's own grace period) do not.
pub(crate) const ENGINE_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How many calls to the engine ran into [`ENGINE_CALL_TIMEOUT`] since the agent started.
static ENGINE_CALL_TIMEOUTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The number of calls to the engine dropped at [`ENGINE_CALL_TIMEOUT`] since the agent started.
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn engine_call_timeouts() -> u64 {
    ENGINE_CALL_TIMEOUTS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
thread_local! {
    /// A test may shorten the timeout of the calls made on its own thread (a current-thread runtime): see
    /// [`set_call_timeout_for_test`]. A paused clock cannot serve a test that needs a real answer AND a timeout (the
    /// runtime jumps the paused clock to the next timer whenever it waits for the socket), so that test runs on the
    /// real clock with a short timeout.
    static CALL_TIMEOUT_OVERRIDE: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// Test only: the calls made from this thread time out after `timeout` until the returned guard is dropped.
#[cfg(all(test, unix))]
pub(crate) fn set_call_timeout_for_test(timeout: std::time::Duration) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            CALL_TIMEOUT_OVERRIDE.with(|c| c.set(None));
        }
    }
    CALL_TIMEOUT_OVERRIDE.with(|c| c.set(Some(timeout)));
    Restore
}

/// The timeout a call to the engine has now ([`ENGINE_CALL_TIMEOUT`]; a test may shorten it, see
/// [`set_call_timeout_for_test`]): Stream Web tells a read that hung from one that the deadline of the poll cut sooner by it.
pub(crate) fn call_timeout() -> std::time::Duration {
    #[cfg(test)]
    if let Some(timeout) = CALL_TIMEOUT_OVERRIDE.with(|c| c.get()) {
        return timeout;
    }
    ENGINE_CALL_TIMEOUT
}

/// Runs one call to the engine within [`ENGINE_CALL_TIMEOUT`]; past it the call is dropped (its connection with it),
/// counted ([`engine_call_timeouts`]) and logged at WARN on the 1st, 2nd, 4th, 8th ... timeout (a hung engine is
/// hit by every call of every cycle: the log stays bounded), and the caller gets an [`AnswerError::TimedOut`].
async fn within_call_timeout<T>(
    what: &'static str,
    call: impl std::future::Future<Output = Result<T, BoxError>>,
) -> Result<T, BoxError> {
    let limit = call_timeout();
    match tokio::time::timeout(limit, call).await {
        Ok(answer) => answer,
        Err(_) => {
            let total = ENGINE_CALL_TIMEOUTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if total.is_power_of_two() {
                tracing::warn!(
                    what,
                    timeout_secs = limit.as_secs(),
                    timeouts_total = total,
                    "the engine did not answer a call in time: the call was dropped"
                );
            }
            Err(AnswerError::TimedOut {
                what,
                secs: limit.as_secs(),
            }
            .into())
        }
    }
}

/// The most bytes of one answer of the engine that the agent reads for a LIST (VEZHA-208 E-CONT-2, QA finding F3).
/// A real answer is far under it (a list of 10 000 containers is about 16 MB); a broken engine or a proxy that
/// sends more is an error, and nothing past the limit is read: the agent holds at most this much of one answer
/// (and the string made of it), not whatever the peer sends in the time the call is given.
pub(super) const MAX_ENGINE_ANSWER: usize = 32 * 1024 * 1024;

/// The most bytes of an answer that describes ONE container, a stats call or an inspect (VEZHA-208 E-CONT-3, QA
/// finding F14). Such an answer is a few KB (an inspect with a long environment, 100 KB at the most); the cap
/// of a list is 32 times that, and the sweep has six stats calls in flight: six answers of 32 MiB made +240 MiB
/// of peak memory of the agent. Over it the read is an [`AnswerError::TooLarge`] and nothing past it is read.
pub(super) const MAX_OBJECT_ANSWER: usize = 1024 * 1024;

/// The body of an answer as text, at most `max` bytes; one byte more is an error (no more is read).
async fn read_capped(body: hyper::body::Incoming, max: usize) -> Result<String, BoxError> {
    use http_body_util::{BodyExt, LengthLimitError, Limited};
    use hyper::body::Body;

    // an engine that says how long the answer is, and says more than the cap, is not read at all
    if body.size_hint().lower() > max as u64 {
        return Err(AnswerError::TooLarge { max }.into());
    }
    let bytes = Limited::new(body, max)
        .collect()
        .await
        .map_err(|e| match e.downcast_ref::<LengthLimitError>() {
            Some(_) => AnswerError::TooLarge { max },
            None => AnswerError::BrokeOff(e.to_string()),
        })?
        .to_bytes();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A GET for the answers the agent parses as JSON (the list of running containers): the body of the answer
/// whatever its status, capped at [`MAX_ENGINE_ANSWER`], and on Windows with the retry while the pipe is busy.
pub(super) async fn docker_get_answer(socket: &str, path: &str) -> Result<String, BoxError> {
    docker_get_answer_max(socket, path, MAX_ENGINE_ANSWER).await
}

/// [`docker_get_answer`] with the cap of the caller.
pub(super) async fn docker_get_answer_max(
    socket: &str,
    path: &str,
    max: usize,
) -> Result<String, BoxError> {
    Ok(docker_get_status_max(socket, path, max).await?.1)
}

// ---- log reads (VEZHA-208 E-CONT-3, QA finding F15) ------------------------------------------------------------

/// The most bytes of a container LOG that one read holds (8 MiB). The list, the stats and the inspect are what an
/// engine sends; a log is what a CONTAINER writes, so a workload on the host (a chatty or a hostile one) fills it,
/// and the Stream Web collector reads it every 60 s without anybody opening a page: a log of 192 MiB made the agent
/// hold +394 MiB before the old code cut it. Over the cap the read keeps 8 MiB (the most recent for the log
/// command, the first for the poll, see their functions) and says so.
pub(crate) const LOG_READ_MAX: usize = 8 * 1024 * 1024;

/// How many log reads were cut at [`LOG_READ_MAX`] since the agent started.
static LOG_READS_TRUNCATED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The number of log reads cut at [`LOG_READ_MAX`] since the agent started (also in the warning each cut logs).
#[allow(dead_code)] // read by the tests; no runtime consumer until the owner decides on a self-metric for it
pub fn log_reads_truncated() -> u64 {
    LOG_READS_TRUNCATED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Counts and logs a cut log read on `counter` (a parameter so that the tests count on their own).
fn count_truncation(counter: &std::sync::atomic::AtomicU64, max: usize, what: &str) {
    let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    tracing::warn!(
        cap_bytes = max,
        truncated_reads_total = total,
        "container log read cut at the cap: {what}"
    );
}

/// The most recent `max` bytes of a body and how many bytes before them were dropped. Memory: `max` plus one chunk
/// (the chunks are kept whole and dropped from the front; the front one is trimmed at the end), whatever the size
/// of the body.
pub(super) async fn collect_tail<B>(mut body: B, max: usize) -> Result<(Vec<u8>, u64), BoxError>
where
    B: hyper::body::Body<Data = hyper::body::Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    use http_body_util::BodyExt;
    use std::collections::VecDeque;

    let mut chunks: VecDeque<hyper::body::Bytes> = VecDeque::new();
    let (mut held, mut dropped) = (0usize, 0u64);
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.map_err(|e| -> BoxError { e.into() })?.into_data() else {
            continue;
        };
        held += data.len();
        chunks.push_back(data);
        while let Some(front) = chunks.front().filter(|front| held - front.len() >= max) {
            held -= front.len();
            dropped += front.len() as u64;
            chunks.pop_front();
        }
    }
    Ok(join_tail(&chunks, held, max, dropped))
}

/// The last `max` bytes of the chunks (`held` bytes in all; the front chunk is trimmed) and the number of bytes
/// that were dropped before them (`dropped` already, plus what the trim of the front chunk drops).
fn join_tail(
    chunks: &std::collections::VecDeque<hyper::body::Bytes>,
    held: usize,
    max: usize,
    dropped: u64,
) -> (Vec<u8>, u64) {
    let excess = held.saturating_sub(max);
    let mut out = Vec::with_capacity(held - excess);
    for (at, chunk) in chunks.iter().enumerate() {
        out.extend_from_slice(&chunk[if at == 0 { excess } else { 0 }..]);
    }
    (out, dropped + excess as u64)
}

/// A log read of the log COMMAND (`tail` lines for a person to read) was cut: say so in the counter and the log.
/// The visible marker is the notice of [`cap_log_output`]: the 3 MiB cut of the answer always applies to what an
/// 8 MiB read dropped bytes from.
pub(super) fn note_dropped_log_bytes(
    dropped: u64,
    max: usize,
    counter: &std::sync::atomic::AtomicU64,
) {
    if dropped > 0 {
        count_truncation(
            counter,
            max,
            &format!("{dropped} older bytes were not kept"),
        );
    }
}

/// The first `max` bytes of a body and whether there was more (nothing past `max` is read: the connection is
/// closed by dropping the body).
pub(super) async fn collect_prefix<B>(mut body: B, max: usize) -> Result<(Vec<u8>, bool), BoxError>
where
    B: hyper::body::Body<Data = hyper::body::Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    use http_body_util::BodyExt;

    let mut out: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.map_err(|e| -> BoxError { e.into() })?.into_data() else {
            continue;
        };
        let room = max - out.len();
        if data.len() > room {
            out.extend_from_slice(&data[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&data);
    }
    Ok((out, false))
}

/// The first-byte rule that tells a framed log from a TTY one when the container's `Config.Tty` is not known (the
/// fallback of [`log_is_framed`]): a first byte that is not printable ASCII is taken for a frame header, else for
/// a TTY. A heuristic, wrong for a TTY log that starts with a line break, an escape or a non-ASCII character, and
/// for a framed log whose first header is printable; it is the fallback only.
fn looks_framed(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|b| !(0x20..=0x7e).contains(b))
}

/// [`finish_prefix_for`] with no `Config.Tty` (the first-byte rule decides); the tests of E-CONT-3 and E-CONT-4 call it.
#[cfg(test)]
pub(super) fn finish_prefix(
    bytes: Vec<u8>,
    cut: bool,
    max: usize,
    counter: &std::sync::atomic::AtomicU64,
) -> Vec<u8> {
    finish_prefix_for(bytes, cut, max, counter, None)
}

/// `bytes` as the answer of a poll: unchanged when nothing was cut; else cut to whole frames (a framed stream)
/// or as it is (a TTY), followed by a marker the demux reads as one log line of stderr, and counted. Bytes in,
/// bytes out (E-CONT-4, F20): the answer is never turned into text before the demux has cut the frames out of it, so
/// a frame size with a byte over 0x7f is read as it is, and the answer is never longer than the bytes read.
///
/// `tty` is the container's `Config.Tty` when it is known (VEZHA-208 E-CONT-5): it, and not the first byte of the
/// log, says whether `bytes` are frames ([`log_is_framed`]).
pub(super) fn finish_prefix_for(
    mut bytes: Vec<u8>,
    cut: bool,
    max: usize,
    counter: &std::sync::atomic::AtomicU64,
    tty: Option<bool>,
) -> Vec<u8> {
    if cut {
        // a cut piece of the poll is routine since E-CONT-7 (the poll reads the window in pieces within its cycle and
        // says so at WARN when it cannot keep up: `streamweb`): counted, and logged below WARN
        let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        tracing::debug!(
            cap_bytes = max,
            truncated_reads_total = total,
            "container log read cut at the cap: the poll goes on from the last line it kept"
        );
        let mut marker =
            format!("{LOG_CUT_MARKER_PREFIX}{max} bytes; the rest of this read was not kept]\n");
        if log_is_framed(tty, &bytes) {
            bytes.truncate(whole_frames(&bytes));
            // the engine may end a frame in the middle of a line (a long line comes in several frames): the marker
            // starts a line of its own, or the collector would read it glued to the fragment (E-CONT-4)
            if bytes.last().is_some_and(|b| *b != b'\n') {
                marker.insert(0, '\n');
            }
            bytes.extend_from_slice(&[2, 0, 0, 0]);
            bytes.extend_from_slice(&(marker.len() as u32).to_be_bytes());
        } else if let Some(at) = bytes.iter().rposition(|b| *b == b'\n') {
            // a TTY log is text: end on its last whole line (a half line would be read as a line of its own)
            bytes.truncate(at + 1);
        } else {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(marker.as_bytes());
    }
    bytes
}

/// The length of the longest prefix of `bytes` that is whole frames of the multiplexed log stream (an 8-byte
/// header, its size, the payload); a frame that the end of `bytes` cuts is not in it.
fn whole_frames(bytes: &[u8]) -> usize {
    let mut whole = 0;
    while whole + 8 <= bytes.len() {
        let size = [4, 5, 6, 7].map(|at| bytes[whole + at]);
        let end = whole + 8 + u32::from_be_bytes(size) as usize;
        if end > bytes.len() {
            break;
        }
        whole = end;
    }
    whole
}

/// Opens the engine's named pipe, trying again while every instance of it is busy (ERROR_PIPE_BUSY, 231).
/// The engine serves a pipe with one instance waiting for the next client, so the six calls the container
/// sweep makes at once meet "all pipe instances are busy" (measured on Docker Desktop: 14 of 24 calls failed
/// with it): a busy pipe is a wait of milliseconds, not a failed call. At most 100 tries, 10 ms apart; the
/// caller's own limit on the call is shorter.
#[cfg(windows)]
async fn open_pipe(
    socket: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    loop {
        match ClientOptions::new().open(socket) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 100 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            other => return other,
        }
    }
}
