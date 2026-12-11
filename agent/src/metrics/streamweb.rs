//! Stream Web — live docker-logs tailer for containerised web servers
//! whose access logs are NOT exposed to the host FS (classic Traefik
//! default, minimal nginx/apache images).
//!
//! Unlike `webstats.rs` (file tailer), this module polls the Docker
//! Engine's `/containers/{id}/logs?since=` every 60 s, parses each line
//! through the appropriate format (nginx/apache CLF, Traefik JSON), and
//! maintains a rolling 60 s per-IP offender aggregator.
//!
//! # The cursor (VEZHA-208 E-CONT-6)
//!
//! Each poll asks for `timestamps=true` and keeps, per container, the newest engine stamp it has seen. A line is
//! delivered only when its stamp is after that cursor, and the stamp is cut off before the collector sees the line,
//! so a line written in the boundary second of a read is counted once, not in two polls. The rules (a clock step, a
//! line without a stamp, a line cut in the middle, a restart) are in `streamweb_cursor.rs`.
//!
//! # Churn resilience (important!)
//!
//! Containers are keyed by a **stable identity** (Compose service name →
//! Swarm service name → container name), NEVER by container ID. IDs
//! change on every restart/replace; keying by them would silently drop
//! us from the stream after each `compose up -d`.
//!
//! `reconcile()` runs on every cycle, re-lists running containers, and:
//! * adds new entries for newly classified containers,
//! * resets the cursor (and `since`) to `now` when a known key's ID changes
//!   (a redeploy — don't reprocess the new container's history buffer),
//! * removes entries whose key is gone.
//!
//! # Skip rule
//!
//! If a classified container has a log directory **bind-mounted** to the
//! host, Stream Web skips it — `webstats.rs::collect_log_sources()` already
//! picks those up via the regular file tailer. No double counting.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;

use crate::clock::{self, Timestamp};
use crate::grpc::proto::{StreamWebEntry, WebOffenderIp, WebServerDiscovery};

/// The cache of the per-cycle output the Stream Web worker publishes into and the web collector
/// reads (VEZHA-208 S1: it was a process-wide static; the collector adapter owns it now).
pub type SnapshotCache = Arc<Mutex<Vec<StreamWebEntry>>>;

/// The capability flags of the always-on discovery loop of `main`. Process-wide on purpose: the loop
/// lives as long as the process, outside every stream and every collector registry (a registry is
/// made for each stream); the web collector reads it through [`discovery`].
pub static STREAM_WEB_DISCOVERY: Mutex<Option<WebServerDiscovery>> = Mutex::new(None);

/// The latest discovery result (`None` until the first round of the loop has finished).
pub fn discovery() -> Option<WebServerDiscovery> {
    STREAM_WEB_DISCOVERY
        .lock()
        .map(|d| d.clone())
        .unwrap_or(None)
}

/// Minimum errors an IP must accumulate in a window to appear in the
/// offender list — cooldown against one-off 404s spawning series.
const OFFENDER_ERROR_THRESHOLD: u64 = 3;
/// Upper bound on offenders per container per window.
const OFFENDER_TOP_N: usize = 10;
/// Poll cadence (also the rolling-window width).
const CYCLE_SECS: u64 = 60;

/// Always-on discovery loop. Runs independently of viewer presence so the
/// UI capability flags (`webNativeDetected`, `webStreamDetected`) are always
/// fresh — *without* this, the sub-nav links to Web Stats and Stream Web
/// only appear after a viewer is already looking at them, which is a
/// chicken-and-egg deadlock. The loop is cheap: it only lists + classifies
/// containers and checks file existence; it never tails logs.
///
/// Spawned unconditionally at agent startup (see `main.rs`).
pub fn spawn_discovery_loop() {
    std::thread::spawn(|| {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%e, "web-discovery: tokio runtime build failed");
                return;
            }
        };
        rt.block_on(async move {
            tracing::info!("web-discovery loop started");
            loop {
                refresh_discovery().await;
                tokio::time::sleep(Duration::from_secs(DISCOVERY_CADENCE_SECS)).await;
            }
        });
    });
}

/// One discovery iteration: compute capability flags and publish them.
///
/// IMPORTANT: this runs inside a tokio current-thread runtime (see
/// `spawn_discovery_loop` above), so every call here must avoid
/// starting a nested runtime. That's why we go through
/// `host_file_log_sources()` (pure sync, no Docker) + inline async
/// Docker calls — NOT through `collect_log_sources_public()`, whose
/// internal `discover_containerised_web_logs()` spins up its own
/// runtime and panics if one is already in flight.
async fn refresh_discovery() {
    // 1) Host-installed web servers (pure sync, safe in any context).
    let host_sources = crate::metrics::webstats::host_file_log_sources();
    let mut native = !host_sources.is_empty();

    // 1a) Host process probe — detect `apache -> /dev/null` / nginx
    //     `access_log /dev/null;`. The process is running, just not
    //     producing any data for us to tail. UI surfaces this so the
    //     operator sees "app is live but logs disabled" instead of a
    //     silently missing page.
    let mut logs_disabled: Vec<String> = Vec::new();
    for (kind, probe) in crate::metrics::webstats::probe_host_web_server_logs() {
        match probe {
            crate::metrics::webstats::AccessLogProbe::DisabledToDevNull => {
                logs_disabled.push(format!("{kind} (host, /dev/null)"));
            }
            // Found / NoLogFd / NotRunning: no extra UI signal needed.
            // Found is already in `host_sources`; NoLogFd fades in as
            // soon as the first request hits the server.
            _ => {}
        }
    }

    // 2) Containerised: iterate live containers and split into
    //    bind-mount (→ native, the file tailer will read the host
    //    path) and stdout-only (→ streamed, Stream Web owns these).
    //    A container whose args/env redirect logs to /dev/null goes
    //    into `logs_disabled` instead.
    let mut streamed: Vec<String> = Vec::new();
    if let Ok(containers) = crate::process::docker::list_running_containers().await {
        for c in containers {
            let image = c["Image"].as_str().unwrap_or_default();
            let Some(server_type) = crate::metrics::webstats::classify_web_image_public(image)
            else { continue };
            let id = match c["Id"].as_str() { Some(s) => s, None => continue };
            let inspect = crate::process::docker::inspect_container_for(
                crate::process::docker::docker_socket_path(),
                id,
                crate::process::docker::InspectUse::StreamWeb,
            )
            .await
            .ok();

            let labels = c["Labels"].clone();
            let key = stable_container_key(&c, &labels);
            let display = display_name(&c, &labels, &key);

            // Disabled-logs probe first — a container with access_log
            // redirected to /dev/null has nothing to tail regardless of
            // how its mounts are wired up.
            if let Some(ref v) = inspect {
                if crate::metrics::webstats::container_logs_disabled(v) {
                    logs_disabled.push(format!("{server_type} ({display} — {key})"));
                    continue;
                }
            }

            let bind_mount = inspect.as_ref().and_then(|v| find_bind_mount(server_type, v));
            if bind_mount.is_some() {
                native = true;
                continue;
            }
            streamed.push(format!("{display} ({key})"));
        }
    }

    let discovery = WebServerDiscovery {
        native_detected: native,
        streamed_detected: !streamed.is_empty(),
        streamed_containers: streamed,
        logs_disabled,
    };
    if let Ok(mut d) = STREAM_WEB_DISCOVERY.lock() {
        *d = Some(discovery);
    }
}

/// Discovery re-evaluation cadence. Short enough that flipping a container
/// on or off reflects in the UI within a minute; long enough that we don't
/// hammer the Docker socket.
const DISCOVERY_CADENCE_SECS: u64 = 60;

/// Clear `snapshots` on the exit of run `mine`, unless a newer run has started since.
fn clear_snapshots_if_latest_run(
    snapshots: &Mutex<Vec<StreamWebEntry>>,
    latest: &AtomicU64,
    mine: u64,
) {
    if latest.load(Ordering::SeqCst) == mine {
        if let Ok(mut s) = snapshots.lock() {
            s.clear();
        }
    }
}

/// Start a run of the Stream Web worker: it publishes into `snapshots` until `running` is cleared.
/// `generations` counts the runs that were started on this cache: a thread that is still asleep when the
/// next run starts exits late, and its exit must not wipe the snapshots of that newer run (VEZHA-155).
pub fn spawn_stream_web_collector(
    running: Arc<AtomicBool>,
    snapshots: SnapshotCache,
    generations: Arc<AtomicU64>,
) {
    let generation = generations.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%e, "stream-web: tokio runtime build failed");
                return;
            }
        };
        let published = snapshots.clone();
        rt.block_on(async move {
            tracing::info!("stream-web data collector started");
            let mut state = StreamWebState::new(published);
            while running.load(Ordering::Relaxed) {
                state.reconcile().await;
                state.poll_and_snapshot().await;
                tokio::time::sleep(Duration::from_secs(CYCLE_SECS)).await;
            }
            tracing::info!("stream-web data collector stopped");
        });
        // Clear per-window snapshots on exit. The capability flags
        // (STREAM_WEB_DISCOVERY) are owned by the always-on discovery
        // loop, not this on-demand data collector — leaving them alone
        // keeps the UI sub-nav stable across collector restarts. A run that was restarted under
        // it leaves the snapshots to the newer run.
        clear_snapshots_if_latest_run(&snapshots, &generations, generation);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFormat {
    Clf,
    TraefikJson,
}

struct ContainerEntry {
    key: String,         // stable identity (compose/swarm service or name)
    id: String,
    server_type: String, // nginx | apache | traefik
    format: LogFormat,
    display_name: String,
    /// None = stdout-only (poll it). Some = bind-mount already handled by file tailer.
    bind_mount: Option<PathBuf>,
    /// Where the poll of this container has read to: the newest engine stamp it has seen, and the second to ask
    /// `since` for until it has seen one (VEZHA-208 E-CONT-6; the rules are in `streamweb_cursor.rs`).
    cursor: cursor::Cursor,
    /// `Config.Tty` of the container `id`, from its inspect (VEZHA-208 E-CONT-5): it says whether the log is the
    /// framed stream or plain text. Kept with the entry, so a poll never makes an inspect of its own; `None` when
    /// no inspect of this container has answered (the poll then falls back to the first-byte rule).
    tty: Option<bool>,
}

/// The `Config.Tty` to keep for a container after a reconcile. A fresh answer always wins. Without one (the inspect
/// failed or was over its cap) the old value stays ONLY while the container id is the same: the flag belongs to a
/// container, not to its key, and a recreated container (a new id under the same key) may have another value, so
/// its old flag is dropped and the poll falls back to the first-byte rule.
fn kept_tty(same_id: bool, kept: Option<bool>, fresh: Option<bool>) -> Option<bool> {
    match fresh {
        Some(_) => fresh,
        None if same_id => kept,
        None => None,
    }
}

pub(crate) struct StreamWebState {
    /// Key = stable identity (see module docs). Value = per-container state.
    containers: HashMap<String, ContainerEntry>,
    clf_re: Regex,
    /// Where each cycle's snapshots are published.
    snapshots: SnapshotCache,
    /// The engine's socket (the process-wide one; the tests serve a fake one).
    socket: String,
}

impl StreamWebState {
    pub(crate) fn new(snapshots: SnapshotCache) -> Self {
        Self::on_socket(snapshots, crate::process::docker::docker_socket_path())
    }

    pub(crate) fn on_socket(snapshots: SnapshotCache, socket: &str) -> Self {
        Self {
            snapshots,
            socket: socket.to_string(),
            containers: HashMap::new(),
            // Groups: 1=ip 2=time 3=method 4=path 5=status 6=bytes
            clf_re: Regex::new(
                r#"^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-)"#,
            )
            .expect("Invalid stream-web CLF regex"),
        }
    }

    pub(crate) async fn reconcile(&mut self) {
        let containers =
            match crate::process::docker::list_running_containers_at(&self.socket).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(%e, "stream-web: list_running_containers failed");
                    Vec::new()
                }
            };

        let now_unix = now_unix_seconds();
        let mut seen_keys: Vec<String> = Vec::new();

        for container in containers {
            let image = container["Image"].as_str().unwrap_or_default();
            let server_type = match crate::metrics::webstats::classify_web_image_public(image) {
                Some(s) => s.to_string(),
                None => continue,
            };
            let id = match container["Id"].as_str() {
                Some(s) => s.to_string(),
                None => continue,
            };
            let labels = container["Labels"].clone();
            let key = stable_container_key(&container, &labels);
            let display = display_name(&container, &labels, &key);

            seen_keys.push(key.clone());

            let inspect = crate::process::docker::inspect_container_for(
                &self.socket,
                &id,
                crate::process::docker::InspectUse::StreamWeb,
            )
            .await
            .ok();
            let bind_mount = inspect
                .as_ref()
                .and_then(|v| find_bind_mount(&server_type, v));
            let format = detect_format(&server_type, inspect.as_ref());
            let tty = inspect
                .as_ref()
                .and_then(crate::process::docker::tty_of_inspect);

            match self.containers.get_mut(&key) {
                Some(existing) => {
                    let same_id = existing.id == id;
                    existing.tty = kept_tty(same_id, existing.tty, tty);
                    if !same_id {
                        tracing::info!(key = %key, old = %existing.id, new = %id,
                            "stream-web: container re-ID'd, resetting cursor");
                        existing.id = id;
                        existing.cursor = cursor::Cursor::starting_at(now_unix);
                    }
                    existing.server_type = server_type;
                    existing.format = format;
                    existing.display_name = display;
                    existing.bind_mount = bind_mount;
                }
                None => {
                    tracing::info!(key = %key, server = %server_type,
                        stdout_only = bind_mount.is_none(),
                        "stream-web: new container");
                    self.containers.insert(
                        key.clone(),
                        ContainerEntry {
                            key,
                            id,
                            server_type,
                            format,
                            display_name: display,
                            bind_mount,
                            // Start one window behind so the first cycle has data.
                            cursor: cursor::Cursor::starting_at(now_unix - CYCLE_SECS as i64),
                            tty,
                        },
                    );
                }
            }
        }

        // Drop disappeared keys.
        self.containers.retain(|k, _| seen_keys.contains(k));
    }

    pub(crate) async fn poll_and_snapshot(&mut self) {
        let mut snapshots: Vec<StreamWebEntry> = Vec::new();
        for entry in self.containers.values_mut() {
            if entry.bind_mount.is_some() {
                continue; // file tailer owns it
            }
            // the second this read begins in: a line written after the request is at or after it
            let started_unix = now_unix_seconds();
            let since = entry.cursor.request_since();
            let raw = match crate::process::docker::fetch_logs_since_for(
                &self.socket,
                &entry.id,
                since,
                entry.tty,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(id = %entry.id, %e, "stream-web: log fetch failed");
                    continue;
                }
            };

            // the lines the collector has not seen, the engine's stamp cut off (VEZHA-208 E-CONT-6), and the cursor
            // that goes with them
            let window = cursor::read_window(&log_text_for(&raw, entry.tty), entry.cursor.at);
            let cap = cursor::cursor_cap(clock::now());
            let (next, unstamped) = entry.cursor.after(&window, started_unix, cap);
            if unstamped {
                crate::process::docker::note_unstamped_poll_of(&entry.id, window.unstamped);
            }
            entry.cursor = next;

            let (stats, offenders) = aggregate_window(&self.clf_re, entry.format, &window.lines);
            snapshots.push(build_entry(entry, stats, offenders));
        }

        // Publish atomically.
        if let Ok(mut s) = self.snapshots.lock() {
            *s = snapshots;
        }
    }

    // Capability advertisement (`WebServerDiscovery`) is owned by the
    // always-on `spawn_discovery_loop` above, not by this data loop.
    // Keeping the two decoupled ensures the UI sub-nav appears regardless
    // of whether a viewer is currently looking at Web Stats / Stream Web.
}

// ── Helpers ──────────────────────────────────────────────────────────

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn stable_container_key(container: &serde_json::Value, labels: &serde_json::Value) -> String {
    // Priority: compose service → swarm service → container name
    if let Some(svc) = labels["com.docker.compose.service"].as_str() {
        if let Some(project) = labels["com.docker.compose.project"].as_str() {
            return format!("compose:{project}/{svc}");
        }
        return format!("compose:{svc}");
    }
    if let Some(svc) = labels["com.docker.swarm.service.name"].as_str() {
        return format!("swarm:{svc}");
    }
    let name = container["Names"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|n| n.as_str())
        .map(|s| s.trim_start_matches('/'))
        .unwrap_or("");
    format!("container:{name}")
}

fn display_name(
    container: &serde_json::Value,
    labels: &serde_json::Value,
    key: &str,
) -> String {
    if let Some(svc) = labels["com.docker.compose.service"].as_str() {
        return svc.to_string();
    }
    if let Some(svc) = labels["com.docker.swarm.service.name"].as_str() {
        return svc.to_string();
    }
    container["Names"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|n| n.as_str())
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or_else(|| key.to_string())
}

fn find_bind_mount(
    server_type: &str,
    inspect: &serde_json::Value,
) -> Option<PathBuf> {
    let mounts = inspect["Mounts"].as_array()?;
    let dests = match server_type {
        "nginx" => &["/var/log/nginx"][..],
        "apache" => &["/var/log/apache2", "/var/log/httpd"][..],
        "traefik" => &["/var/log/traefik", "/logs", "/data/logs", "/etc/traefik/log"][..],
        _ => &[][..],
    };
    for mount in mounts {
        let dest = mount["Destination"].as_str().unwrap_or("");
        for d in dests {
            if dest == *d {
                if let Some(src) = mount["Source"].as_str() {
                    return Some(PathBuf::from(src));
                }
            }
        }
    }
    None
}

fn detect_format(
    server_type: &str,
    inspect: Option<&serde_json::Value>,
) -> LogFormat {
    if server_type != "traefik" {
        return LogFormat::Clf;
    }
    // For Traefik, peek at its CLI args/env to see if --accesslog.format=json.
    if let Some(v) = inspect {
        let args = v["Args"].as_array().cloned().unwrap_or_default();
        let cmd = v["Config"]["Cmd"].as_array().cloned().unwrap_or_default();
        let env = v["Config"]["Env"].as_array().cloned().unwrap_or_default();
        let mut all: Vec<String> = Vec::new();
        for a in args.iter().chain(cmd.iter()).chain(env.iter()) {
            if let Some(s) = a.as_str() {
                all.push(s.to_string());
            }
        }
        if all.iter().any(|s| s.contains("accesslog.format=json")
            || s.contains("TRAEFIK_ACCESSLOG_FORMAT=json"))
        {
            return LogFormat::TraefikJson;
        }
    }
    // Default Traefik file-log format is CLF; assume that.
    LogFormat::Clf
}

/// Docker's container log API multiplexes stdout+stderr into 8-byte-framed
/// chunks when the container was started without a TTY (the common case
/// for web servers). Frame layout: `[stream_type, 0, 0, 0, size_u32_be]`
/// followed by `size` bytes of payload. We concatenate payloads, then
/// split by newline.
///
/// It takes the RAW BYTES of the answer (VEZHA-208 E-CONT-4, QA finding F20): the size field of a header is a
/// binary number, and one with a byte over 0x7f (a line of 128 to 255 bytes) is not valid UTF-8, so the old `&str`
/// came out of a lossy conversion that had replaced it with U+FFFD and read the frames after it out of step. The
/// payloads become text only after the frames are cut out and joined: a character that a frame boundary splits is
/// whole again, and a byte that is not UTF-8 becomes U+FFFD inside its own line.
///
/// `tty` is the container's `Config.Tty` when it is known (VEZHA-208 E-CONT-5), and it alone decides whether the
/// bytes are frames or plain text (`crate::process::docker::log_is_framed`): the container has frames exactly when
/// it has no TTY, whatever its first byte is. Only without it does the first byte decide (printable ASCII: plain).
///
/// Since E-CONT-6 the poll reads its lines through `log_text_for` and the cursor (`streamweb_cursor`), which also cut the
/// engine's stamp off; this plain demux is what the tests of the framing read an answer with.
#[cfg(test)]
pub(crate) fn demux_docker_log_stream_for(bytes: &[u8], tty: Option<bool>) -> Vec<String> {
    log_text_for(bytes, tty)
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// The text of a log answer: the payloads of the frames joined (a container without a TTY), or the bytes as they
/// are (a TTY), as UTF-8 with U+FFFD for a byte that is not (see [`demux_docker_log_stream_for`]). The poll reads its
/// lines from it through the cursor (VEZHA-208 E-CONT-6), which needs to see whether the text ends in a line break.
fn log_text_for(bytes: &[u8], tty: Option<bool>) -> String {
    let out: Vec<u8> = if crate::process::docker::log_is_framed(tty, bytes) {
        crate::process::docker::unframe(bytes)
    } else {
        bytes.to_vec()
    };
    // no second copy when the bytes are valid UTF-8 (an 8 MiB answer)
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// [`demux_docker_log_stream_for`] with no `Config.Tty` (the first-byte rule decides); the tests of E-CONT-3 and
/// E-CONT-4 read the poll through it.
#[cfg(test)]
pub(crate) fn demux_docker_log_stream(bytes: &[u8]) -> Vec<String> {
    demux_docker_log_stream_for(bytes, None)
}

struct WindowStats {
    total: u64,
    s2: u64,
    s3: u64,
    s4: u64,
    s5: u64,
}

#[derive(Default)]
struct OffenderAgg {
    count_4xx: u64,
    count_5xx: u64,
    total: u64,
    last_seen: Option<Timestamp>,
}

fn aggregate_window(
    clf_re: &Regex,
    format: LogFormat,
    lines: &[String],
) -> (WindowStats, Vec<(String, OffenderAgg)>) {
    let mut stats = WindowStats { total: 0, s2: 0, s3: 0, s4: 0, s5: 0 };
    let mut per_ip: HashMap<String, OffenderAgg> = HashMap::new();

    for line in lines {
        let parsed = match format {
            LogFormat::Clf => parse_clf_line(clf_re, line),
            LogFormat::TraefikJson => parse_traefik_json(line),
        };
        let Some((ip, status, ts)) = parsed else { continue };
        stats.total += 1;
        let class = status / 100;
        match class {
            2 => stats.s2 += 1,
            3 => stats.s3 += 1,
            4 => stats.s4 += 1,
            5 => stats.s5 += 1,
            _ => {}
        }
        if class == 4 || class == 5 {
            let agg = per_ip.entry(ip).or_default();
            agg.total += 1;
            if class == 4 {
                agg.count_4xx += 1;
            } else {
                agg.count_5xx += 1;
            }
            if agg.last_seen.map(|t| ts > t).unwrap_or(true) {
                agg.last_seen = Some(ts);
            }
        }
    }

    // Cooldown + top N
    let mut offenders: Vec<(String, OffenderAgg)> = per_ip
        .into_iter()
        .filter(|(_, a)| (a.count_4xx + a.count_5xx) >= OFFENDER_ERROR_THRESHOLD)
        .collect();
    offenders.sort_by(|a, b| {
        (b.1.count_4xx + b.1.count_5xx).cmp(&(a.1.count_4xx + a.1.count_5xx))
    });
    offenders.truncate(OFFENDER_TOP_N);
    (stats, offenders)
}

fn parse_clf_line(re: &Regex, line: &str) -> Option<(String, u16, Timestamp)> {
    let caps = re.captures(line)?;
    let ip = caps.get(1)?.as_str().to_string();
    let ts_raw = caps.get(2)?.as_str();
    let status: u16 = caps.get(5)?.as_str().parse().ok()?;
    let ts = clock::parse_clf(ts_raw)?;
    Some((ip, status, ts))
}

/// Traefik v2+ JSON access log: every line is one JSON object per
/// request. We extract the fields we need and ignore the rest.
fn parse_traefik_json(line: &str) -> Option<(String, u16, Timestamp)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let ip = v["ClientHost"].as_str()
        .or_else(|| v["client_host"].as_str())?
        .to_string();
    let status = v["DownstreamStatus"].as_u64()
        .or_else(|| v["downstream_status"].as_u64())? as u16;
    let ts_raw = v["StartUTC"].as_str()
        .or_else(|| v["time"].as_str())
        .or_else(|| v["StartLocal"].as_str())?;
    let ts = clock::parse_rfc3339(ts_raw).unwrap_or_else(clock::now);
    Some((ip, status, ts))
}

fn build_entry(
    entry: &ContainerEntry,
    stats: WindowStats,
    offenders: Vec<(String, OffenderAgg)>,
) -> StreamWebEntry {
    let error_rate_pct = if stats.total > 0 {
        ((stats.s4 + stats.s5) as f64 / stats.total as f64) * 100.0
    } else {
        0.0
    };
    let offender_count = offenders.len() as i64;
    let mut worst = 0.0f64;
    let top_offenders: Vec<WebOffenderIp> = offenders
        .into_iter()
        .map(|(ip, agg)| {
            let rate = if agg.total > 0 {
                (agg.count_4xx + agg.count_5xx) as f64 / agg.total as f64 * 100.0
            } else {
                0.0
            };
            if rate > worst {
                worst = rate;
            }
            WebOffenderIp {
                ip,
                count_4xx: agg.count_4xx as i64,
                count_5xx: agg.count_5xx as i64,
                total: agg.total as i64,
                error_rate_pct: rate,
                last_seen: agg.last_seen.map(|t| prost_types::Timestamp {
                    seconds: clock::unix_secs(t),
                    nanos: 0,
                }),
            }
        })
        .collect();

    StreamWebEntry {
        server_type: entry.server_type.clone(),
        container_key: entry.key.clone(),
        container_name: entry.display_name.clone(),
        format: match entry.format {
            LogFormat::Clf => "clf".to_string(),
            LogFormat::TraefikJson => "traefik-json".to_string(),
        },
        requests_per_min: stats.total as i64,
        status_2xx: stats.s2 as i64,
        status_3xx: stats.s3 as i64,
        status_4xx: stats.s4 as i64,
        status_5xx: stats.s5 as i64,
        error_rate_pct,
        top_offenders,
        offender_count,
        worst_error_rate_pct: worst,
    }
}



/// The cursor of the poll: where it has read to, by the engine's own stamps (VEZHA-208 E-CONT-6).
#[path = "streamweb_cursor.rs"]
mod cursor;

/// The poll lays a log out by the container's `Config.Tty` (VEZHA-208 E-CONT-5), against a fake engine on a unix socket.
#[cfg(all(test, unix))]
#[path = "streamweb_econt5_socket_tests.rs"]
mod econt5_socket_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression guard for the missing-web-pages outage: a previous
    /// implementation of `refresh_discovery` called
    /// `collect_log_sources_public()`, which internally spins up a
    /// tokio runtime and `block_on`s inside it. When the discovery
    /// loop is already running under a tokio current-thread runtime
    /// (see `spawn_discovery_loop`), that nested `block_on` panics
    /// with "Cannot start a runtime from within a runtime", the
    /// background thread dies, `STREAM_WEB_DISCOVERY` stays `None`,
    /// and the Web Stats + Stream Web sub-nav links never appear.
    ///
    /// We exercise `refresh_discovery` inside a tokio current-thread
    /// runtime (same shape as production) and require that it
    /// completes without panicking. Host discovery on a dev box finds
    /// nothing and any attempted Docker call swallows its own error,
    /// so the function is safe to run in CI; the test is specifically
    /// about proving the function does not panic under an ambient
    /// tokio context.
    #[tokio::test(flavor = "current_thread")]
    async fn refresh_discovery_does_not_panic_in_async_context() {
        // If this line panics the test fails — regression is caught.
        refresh_discovery().await;
    }

    /// VEZHA-155: a thread of a stopped run that wakes up after the next run started must not clear
    /// the snapshots of the new run; the latest run still clears them when it ends.
    #[test]
    fn a_stale_run_does_not_clear_the_snapshots_of_the_newer_run() {
        let snapshots = Mutex::new(vec![StreamWebEntry::default()]);
        let latest = AtomicU64::new(0);

        // run 1 started, then run 2 started before run 1's thread woke up and exited
        latest.store(1, Ordering::SeqCst);
        latest.store(2, Ordering::SeqCst);
        clear_snapshots_if_latest_run(&snapshots, &latest, 1);
        assert_eq!(
            snapshots.lock().unwrap().len(),
            1,
            "the stale run cleared the snapshots of the new run"
        );

        // the latest run clears them when it ends
        clear_snapshots_if_latest_run(&snapshots, &latest, 2);
        assert!(
            snapshots.lock().unwrap().is_empty(),
            "the latest run left its snapshots behind"
        );
    }

    /// Every start of the collector takes a new, higher generation.
    #[test]
    fn every_start_takes_a_new_generation() {
        // (the counter belongs to the caller now: a collector instance, here the test)
        let generations = Arc::new(AtomicU64::new(0));
        let snapshots: SnapshotCache = Arc::new(Mutex::new(Vec::new()));
        let flag = Arc::new(AtomicBool::new(false)); // false: the thread's loop ends at once
        spawn_stream_web_collector(flag.clone(), snapshots.clone(), generations.clone());
        spawn_stream_web_collector(flag, snapshots, generations.clone());
        assert_eq!(generations.load(Ordering::SeqCst), 2);
    }
}
