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
pub(super) async fn docker_logs_at(
    socket: &str,
    id: &str,
    tail: u32,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let path = container_logs_path(id, tail)?;
    let logs = docker_get(socket, &path).await?;
    Ok(cap_log_output(logs, DOCKER_LOGS_MAX_OUTPUT_BYTES))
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

pub(super) fn docker_socket_path() -> &'static str {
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
    let socket = docker_socket_path();
    if !docker_socket_exists(socket) {
        return Ok(Vec::new());
    }
    list_containers(socket).await
}

/// Public wrapper: inspect a container. The returned JSON carries the full
/// `Mounts` array — that is how we discover where an in-container log path
/// is exposed on the host filesystem.
pub async fn inspect_container(
    id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    inspect_container_at(docker_socket_path(), id).await
}

/// [`inspect_container`] on a given socket (the tests serve a fake one).
pub(super) async fn inspect_container_at(
    socket: &str,
    id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let path = format!("/containers/{id}/json");
    let body = docker_get_answer(socket, &path).await?;
    Ok(serde_json::from_str(&body)?)
}

/// Public wrapper: fetch stdout+stderr log output for a container since
/// `since_unix` (inclusive). Used by the Stream Web collector which
/// polls every 60 s rather than holding a persistent stream. The body
/// is returned as received — callers are responsible for demultiplexing
/// the 8-byte Docker frame headers (see `streamweb::demux_docker_log_stream`).
pub async fn fetch_logs_since(
    id: &str,
    since_unix: i64,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let socket = docker_socket_path();
    let path = format!(
        "/containers/{id}/logs?stdout=true&stderr=true&since={since_unix}&timestamps=false&tail=0"
    );
    docker_get(socket, &path).await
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
async fn docker_get(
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
        .uri(path)
        .header("Host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(windows)]
async fn docker_get(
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
        .uri(path)
        .header("Host", "localhost")
        .body(Empty::<hyper::body::Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&body).into_owned())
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

/// A GET that hands back the status with the body (`docker_get` keeps only the body and so reads
/// the error answer of the engine, a JSON `{"message": ...}`, as if it were the answer). The
/// container sweep (`container_sweep.rs`) needs to tell the two apart.
pub(super) async fn docker_get_status(
    socket: &str,
    path: &str,
) -> Result<(hyper::StatusCode, String), Box<dyn std::error::Error + Send + Sync>> {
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
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let body = read_capped(resp.into_body(), MAX_ENGINE_ANSWER).await?;
    Ok((status, body))
}

/// The most bytes of one answer of the engine that the agent reads for a list, a stats call or an inspect
/// (VEZHA-208 E-CONT-2, QA finding F3). A real answer is far under it (a list of 10 000 containers is about
/// 16 MB); a broken engine or a proxy that sends more is an error, and nothing past the limit is read: the
/// agent holds at most this much of one answer (and the string made of it), not whatever the peer sends in
/// the time the call is given.
pub(super) const MAX_ENGINE_ANSWER: usize = 32 * 1024 * 1024;

/// The body of an answer as text, at most `max` bytes; one byte more is an error (no more is read).
async fn read_capped(
    body: hyper::body::Incoming,
    max: usize,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    use http_body_util::{BodyExt, Limited};
    use hyper::body::Body;

    // an engine that says how long the answer is, and says more than the cap, is not read at all
    if body.size_hint().lower() > max as u64 {
        return Err(format!("the answer of the engine is over {max} bytes").into());
    }
    let bytes = Limited::new(body, max)
        .collect()
        .await
        .map_err(|e| format!("the answer of the engine is over {max} bytes or broke off: {e}"))?
        .to_bytes();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A GET for the answers the agent parses as JSON (the list of running containers, an inspect): the body
/// of the answer whatever its status (as `docker_get`, which the log reads keep), but capped at
/// [`MAX_ENGINE_ANSWER`], and on Windows with the retry while the pipe is busy.
pub(super) async fn docker_get_answer(
    socket: &str,
    path: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    Ok(docker_get_status(socket, path).await?.1)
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
