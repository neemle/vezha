use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use flate2::read::GzDecoder;
use regex::Regex;
use uuid::Uuid;

use crate::clock::{self, Timestamp};
use crate::grpc::proto::{WebStatsEntry, WebTopUrl};

/// The cache the web stats worker publishes into and the web collector reads (VEZHA-208 S1: it was a
/// process-wide static; the collector adapter owns it now and hands it to the worker).
pub type WebStatsCache = Arc<Mutex<Vec<WebStatsEntry>>>;

/// Parsed access log line.
struct LogEntry {
    path: String,
    status: u16,
    bytes: u64,
    response_time_ms: f64,
}

/// Per-URL aggregation bucket.
struct UrlStats {
    count: u64,
    total_time_ms: f64,
    total_bytes: u64,
    status_counts: HashMap<u16, u64>,
}

/// Rolling-window aggregator for one log source.
struct WebStatsAggregator {
    server_type: String,
    url_stats: HashMap<String, UrlStats>,
    status_counts: [u64; 6], // index 0 unused, 1=1xx, 2=2xx, 3=3xx, 4=4xx, 5=5xx
    total_requests: u64,
    total_bytes: u64,
    total_response_time_ms: f64,
    window_start: Instant,
}

impl WebStatsAggregator {
    fn new(server_type: &str) -> Self {
        Self {
            server_type: server_type.to_string(),
            url_stats: HashMap::new(),
            status_counts: [0; 6],
            total_requests: 0,
            total_bytes: 0,
            total_response_time_ms: 0.0,
            window_start: Instant::now(),
        }
    }

    fn record(&mut self, entry: LogEntry) {
        self.total_requests += 1;
        self.total_bytes += entry.bytes;
        self.total_response_time_ms += entry.response_time_ms;

        let class = (entry.status / 100) as usize;
        if class >= 1 && class <= 5 {
            self.status_counts[class] += 1;
        }

        let url = self.url_stats.entry(entry.path).or_insert_with(|| UrlStats {
            count: 0,
            total_time_ms: 0.0,
            total_bytes: 0,
            status_counts: HashMap::new(),
        });
        url.count += 1;
        url.total_time_ms += entry.response_time_ms;
        url.total_bytes += entry.bytes;
        *url.status_counts.entry(entry.status).or_insert(0) += 1;
    }

    fn snapshot_and_reset(&mut self) -> WebStatsEntry {
        let avg_rt = if self.total_requests > 0 {
            self.total_response_time_ms / self.total_requests as f64
        } else {
            0.0
        };

        // Top 10 by count
        let mut by_count: Vec<_> = self.url_stats.iter().collect();
        by_count.sort_by_key(|a| std::cmp::Reverse(a.1.count));
        let top_by_count: Vec<WebTopUrl> = by_count
            .iter()
            .take(10)
            .map(|(path, stats)| make_top_url(path, stats))
            .collect();

        // Top 10 by avg response time (only paths with >5 hits)
        let mut by_time: Vec<_> = self
            .url_stats
            .iter()
            .filter(|(_, s)| s.count > 5)
            .collect();
        by_time.sort_by(|a, b| {
            let avg_a = a.1.total_time_ms / a.1.count as f64;
            let avg_b = b.1.total_time_ms / b.1.count as f64;
            avg_b.partial_cmp(&avg_a).unwrap_or(std::cmp::Ordering::Equal)
        });
        let top_by_time: Vec<WebTopUrl> = by_time
            .iter()
            .take(10)
            .map(|(path, stats)| make_top_url(path, stats))
            .collect();

        let entry = WebStatsEntry {
            server_type: self.server_type.clone(),
            vhost: "_".to_string(),
            requests_per_min: self.total_requests as i64,
            status_2xx: self.status_counts[2] as i64,
            status_3xx: self.status_counts[3] as i64,
            status_4xx: self.status_counts[4] as i64,
            status_5xx: self.status_counts[5] as i64,
            avg_response_time_ms: avg_rt,
            bytes_sent: self.total_bytes as i64,
            top_by_count,
            top_by_time,
        };

        // Reset for next window
        self.url_stats.clear();
        self.status_counts = [0; 6];
        self.total_requests = 0;
        self.total_bytes = 0;
        self.total_response_time_ms = 0.0;
        self.window_start = Instant::now();

        entry
    }
}

fn make_top_url(path: &str, stats: &UrlStats) -> WebTopUrl {
    let most_common_status = stats
        .status_counts
        .iter()
        .max_by_key(|(_, &v)| v)
        .map(|(&k, _)| k as i32)
        .unwrap_or(0);
    WebTopUrl {
        path: path.to_string(),
        count: stats.count as i64,
        avg_time_ms: if stats.count > 0 {
            stats.total_time_ms / stats.count as f64
        } else {
            0.0
        },
        bytes: stats.total_bytes as i64,
        status: most_common_status,
    }
}

/// Spawn the web stats collector background thread.
/// Discovers nginx/apache access logs, tails them, and updates `cache`.
pub fn spawn_web_stats_collector(running: Arc<AtomicBool>, cache: WebStatsCache) {
    std::thread::spawn(move || {
        // Skip on Windows
        if cfg!(windows) {
            tracing::info!("Web stats collector skipped on Windows");
            return;
        }

        let re = build_access_log_regex();

        // Discover log files
        let mut sources: Vec<(String, PathBuf)> = Vec::new();
        if let Some(path) = find_nginx_access_log() {
            tracing::info!(?path, "Found nginx access log");
            sources.push(("nginx".to_string(), path));
        }
        if let Some(path) = find_apache_access_log() {
            tracing::info!(?path, "Found apache access log");
            sources.push(("apache".to_string(), path));
        }

        if sources.is_empty() {
            tracing::info!("No nginx/apache access logs found, web stats collector idle");
            // Stay alive but idle, in case logs appear later
            while running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(30));
                // Re-check for logs periodically
                if let Some(path) = find_nginx_access_log() {
                    tracing::info!(?path, "Found nginx access log (delayed)");
                    sources.push(("nginx".to_string(), path));
                    break;
                }
                if let Some(path) = find_apache_access_log() {
                    tracing::info!(?path, "Found apache access log (delayed)");
                    sources.push(("apache".to_string(), path));
                    break;
                }
            }
        }

        if sources.is_empty() {
            tracing::info!("Web stats collector exiting: no logs found");
            return;
        }

        // Open files and seek to end
        let mut tailers: Vec<LogTailer> = Vec::new();
        for (server_type, path) in &sources {
            match LogTailer::open(server_type, path) {
                Ok(t) => tailers.push(t),
                Err(e) => tracing::warn!(?path, %e, "Failed to open access log"),
            }
        }

        let mut aggregators: Vec<WebStatsAggregator> = tailers
            .iter()
            .map(|t| WebStatsAggregator::new(&t.server_type))
            .collect();

        let window = Duration::from_secs(60);

        while running.load(Ordering::Relaxed) {
            // Read new lines from all tailers
            for (i, tailer) in tailers.iter_mut().enumerate() {
                let lines = tailer.read_new_lines();
                for line in lines {
                    if let Some(entry) = parse_access_log_line(&re, &line) {
                        aggregators[i].record(entry);
                    }
                }
            }

            // Check if window has elapsed for any aggregator
            let mut entries = Vec::new();
            for agg in &mut aggregators {
                if agg.window_start.elapsed() >= window {
                    let snap = agg.snapshot_and_reset();
                    if snap.requests_per_min > 0 {
                        entries.push(snap);
                    }
                }
            }

            if !entries.is_empty() {
                if let Ok(mut cache) = cache.lock() {
                    *cache = entries;
                }
            }

            std::thread::sleep(Duration::from_millis(500));
        }

        // Clear cache on exit
        if let Ok(mut c) = cache.lock() {
            c.clear();
        }
        tracing::info!("Web stats collector stopped");
    });
}

/// Tails a single log file, handling rotation.
struct LogTailer {
    server_type: String,
    path: PathBuf,
    reader: BufReader<File>,
    last_inode: u64,
    last_size: u64,
}

impl LogTailer {
    fn open(server_type: &str, path: &PathBuf) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let size = meta.len();
        // Seek to end — only tail new lines
        file.seek(SeekFrom::End(0))?;

        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        #[cfg(not(unix))]
        let inode = 0u64;

        Ok(Self {
            server_type: server_type.to_string(),
            path: path.clone(),
            reader: BufReader::new(file),
            last_inode: inode,
            last_size: size,
        })
    }

    fn read_new_lines(&mut self) -> Vec<String> {
        // Check for log rotation: file might have been replaced
        if self.check_rotation() {
            // Re-open from start of new file
            match File::open(&self.path) {
                Ok(file) => {
                    let meta = file.metadata().ok();
                    #[cfg(unix)]
                    {
                        if let Some(ref m) = meta {
                            use std::os::unix::fs::MetadataExt;
                            self.last_inode = m.ino();
                        }
                    }
                    self.last_size = meta.map(|m| m.len()).unwrap_or(0);
                    self.reader = BufReader::new(file);
                    tracing::info!(path = ?self.path, "Reopened rotated log file");
                }
                Err(e) => {
                    tracing::debug!(path = ?self.path, %e, "Failed to reopen log after rotation");
                    return Vec::new();
                }
            }
        }

        let mut lines = Vec::new();
        let mut buf = String::new();
        loop {
            buf.clear();
            match self.reader.read_line(&mut buf) {
                Ok(0) => break, // EOF
                Ok(_) => {
                    let trimmed = buf.trim_end().to_string();
                    if !trimmed.is_empty() {
                        lines.push(trimmed);
                    }
                }
                Err(_) => break,
            }
        }
        lines
    }

    /// Detect log rotation: inode changed or file was truncated.
    fn check_rotation(&mut self) -> bool {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return false,
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current_inode = meta.ino();
            if current_inode != self.last_inode {
                return true;
            }
        }

        // File truncated (logrotate copytruncate)
        let current_size = meta.len();
        if current_size < self.last_size {
            return true;
        }
        self.last_size = current_size;
        false
    }
}

fn build_access_log_regex() -> Regex {
    // Match the *core* CLF tokens — `[time] "method path proto" status
    // bytes` — ANYWHERE on the line, not just at the start. We don't
    // require leading IP / ident / authuser tokens because real-world
    // LogFormat directives commonly prefix or rearrange them:
    //
    //   - Bitrix-VM and other reverse-proxy setups put X-Real-IP /
    //     X-Forwarded-For BEFORE the standard fields:
    //       %{X-Real-IP}i %{X-Forwarded-For}i %h %l %u %t \"%r\" ...
    //   - Apache `combined-vhost` prefixes the virtualhost name:
    //       %V %h %l %u %t \"%r\" ...
    //   - Nginx with a custom log_format frequently adds upstream timing
    //     fields between the standard ones.
    //
    // We don't actually use the IP for any aggregation (LogEntry has no
    // ip field), so dropping the strict prefix gains broad compatibility
    // at zero analytical cost.
    //
    // Groups: 1=time, 2=method, 3=path, 4=status, 5=bytes
    Regex::new(
        r#"\[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-)"#
    ).expect("Invalid access log regex")
}

/// Match an optional response time at the end of the line, after the
/// combined fields. Two common shapes:
///   - apache %T (seconds, integer): trailing space + number
///   - apache %D (microseconds): trailing space + integer
///   - nginx $request_time (seconds.fraction): trailing space + decimal
/// We capture the LAST whitespace-separated number on the line
/// because operators commonly add it as the final field. If absent
/// (common log format), response_time_ms stays 0.
fn build_response_time_tail_regex() -> Regex {
    Regex::new(r#"\s(\d+\.?\d*)\s*$"#)
        .expect("Invalid response time tail regex")
}

fn parse_access_log_line(re: &Regex, line: &str) -> Option<LogEntry> {
    let caps = match re.captures(line) {
        Some(c) => c,
        None => {
            // Single-line debug for the first ~3 unparseable lines per
            // session — enough to diagnose a non-standard log format
            // without flooding logs on a busy server.
            tracing::trace!(
                "webstats: line did not match access-log regex: {}",
                line.chars().take(200).collect::<String>(),
            );
            return None;
        }
    };
    let status: u16 = caps.get(4)?.as_str().parse().ok()?;
    let bytes_str = caps.get(5)?.as_str();
    let bytes: u64 = if bytes_str == "-" {
        0
    } else {
        bytes_str.parse().unwrap_or(0)
    };
    // Optional tail-position response time. We use a dedicated regex
    // (lazy-init via OnceLock-style static would be ideal but the
    // hot path here is line-bounded; ~µs cost). Heuristic: if the
    // value is > 1000 we assume microseconds (apache %D), otherwise
    // seconds (nginx / apache %T).
    let response_time_ms: f64 = build_response_time_tail_regex()
        .captures(line)
        .and_then(|c| c.get(1).and_then(|m| m.as_str().parse::<f64>().ok()))
        .map(|t| {
            if t > 1000.0 {
                t / 1000.0
            } else {
                t * 1000.0
            }
        })
        .unwrap_or(0.0);

    let path = caps.get(3)?.as_str().to_string();
    // Normalize query strings away for aggregation
    let path = path.split('?').next().unwrap_or(&path).to_string();

    Some(LogEntry {
        path,
        status,
        bytes,
        response_time_ms,
    })
}

/// Discover nginx access log path.
///
/// Primary method: find the running nginx process(es) and read each one's
/// `/proc/<pid>/fd` symlinks to locate an access-log file descriptor the
/// master or its workers have open for writing. This works regardless of
/// config file location, vhost setup, or distro — it asks the living
/// process what it is actually writing to.
///
/// Fallbacks, in order: `nginx -T` config dump (covers the case where
/// access logging is configured but nothing has been logged yet so the
/// fd isn't open); then a small list of common install paths (covers
/// macOS Homebrew etc. where /proc doesn't exist).
fn find_nginx_access_log() -> Option<PathBuf> {
    if let Some(p) = find_access_log_via_running_process(&["nginx"]) {
        return Some(p);
    }
    if let Ok(output) = Command::new("nginx").arg("-T").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("access_log") && !trimmed.contains("off") {
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    if parts.len() >= 2 {
                        let path = PathBuf::from(parts[1].trim_end_matches(';'));
                        if path.exists() {
                            return Some(path);
                        }
                    }
                }
            }
        }
    }
    let candidates = [
        "/var/log/nginx/access.log",
        "/usr/local/var/log/nginx/access.log", // macOS Homebrew
    ];
    for c in &candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Discover apache access log.
///
/// Primary method (same rationale as nginx): locate the apache2/httpd
/// process and inspect its open file descriptors. Apache keeps the
/// access log open for write across its lifecycle, so the fd symlink
/// in `/proc/<pid>/fd/*` points straight at the host path the operator
/// configured — whether that's Debian's `/var/log/apache2/access.log`,
/// RHEL's `/var/log/httpd/access_log`, or a custom `CustomLog
/// /opt/myapp/logs/access.log` buried in a vhost file.
///
/// Fallback: common distro paths (for macOS / BSDs without `/proc`).
fn find_apache_access_log() -> Option<PathBuf> {
    if let Some(p) = find_access_log_via_running_process(&["apache2", "httpd"]) {
        return Some(p);
    }
    let candidates = [
        "/var/log/apache2/access.log",
        "/var/log/httpd/access_log",
        "/var/log/apache2/other_vhosts_access.log",
        "/usr/local/var/log/httpd/access_log",
        // Bitrix VM and a few other distros drop the trailing 'd' from
        // the directory name. /var/log/http/access_log was reported in
        // the wild and isn't covered by the standard list above.
        "/var/log/http/access_log",
        "/var/log/http/access.log",
        // CentOS/RHEL with the SCL httpd24 collection.
        "/opt/rh/httpd24/root/var/log/httpd/access_log",
    ];
    for c in &candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    // Last-resort glob: scan /var/log/ for *any* directory whose name
    // contains "http" or "apache", and pick the first plausible
    // access-log file inside. Catches custom installs that don't fit
    // the candidate list. Agent runs as a service, so /var/log/* is
    // typically readable; a single ~5ms readdir per startup.
    if let Some(p) = scan_var_log_for_apache_access_log() {
        return Some(p);
    }
    None
}

fn scan_var_log_for_apache_access_log() -> Option<PathBuf> {
    let var_log = Path::new("/var/log");
    if !var_log.exists() {
        return None;
    }
    let entries = std::fs::read_dir(var_log).ok()?;
    for entry in entries.flatten() {
        let dir_name = entry.file_name().to_string_lossy().to_lowercase();
        if !(dir_name.contains("http") || dir_name.contains("apache")) {
            continue;
        }
        if !entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            continue;
        }
        // Look for any file in this dir whose name matches the
        // access-log heuristic.
        let inner = std::fs::read_dir(entry.path()).ok()?;
        for file in inner.flatten() {
            let p = file.path();
            if !p.is_file() {
                continue;
            }
            if is_plausible_access_log(&p) {
                tracing::info!(
                    ?p,
                    "Found apache-style access log via /var/log scan",
                );
                return Some(p);
            }
        }
    }
    None
}

/// Outcome of scanning a running web-server process for access-log fds.
/// Used by both discovery (presence flags) and log-disabled detection.
#[derive(Debug, Clone, PartialEq)]
pub enum AccessLogProbe {
    /// Process is running and has an open access log file we can tail.
    Found(PathBuf),
    /// Process is running but its access-log fd points at /dev/null
    /// (or the operator ran `CustomLog /dev/null` / `access_log off;`).
    DisabledToDevNull,
    /// No matching process is running at all.
    NotRunning,
    /// Process is running but exposes no access-log-ish fd. Typical for
    /// fresh starts that haven't logged yet; we treat as "unknown" and
    /// fall back to the default-paths path.
    NoLogFd,
}

/// Public: probe host for an apache or nginx process and report its
/// access-log state. Used by the Stream Web discovery loop to surface
/// "app running but logging disabled" to the UI.
pub fn probe_host_web_server_logs() -> Vec<(String, AccessLogProbe)> {
    let mut out = Vec::new();
    let nginx = probe_access_log(&["nginx"]);
    if nginx != AccessLogProbe::NotRunning {
        out.push(("nginx".to_string(), nginx));
    }
    let apache = probe_access_log(&["apache2", "httpd"]);
    if apache != AccessLogProbe::NotRunning {
        out.push(("apache".to_string(), apache));
    }
    out
}

/// Pre-existing helper's new lower-level cousin — same walk but
/// classifies every outcome instead of folding non-Found into None.
fn probe_access_log(process_names: &[&str]) -> AccessLogProbe {
    if !cfg!(target_os = "linux") {
        return AccessLogProbe::NotRunning;
    }
    let proc_root = Path::new("/proc");
    if !proc_root.exists() {
        return AccessLogProbe::NotRunning;
    }
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return AccessLogProbe::NotRunning;
    };
    let mut matched_any_process = false;
    let mut saw_dev_null_as_log = false;
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        let comm = comm.trim().to_lowercase();
        if !process_names.iter().any(|needle| comm == *needle) {
            continue;
        }
        matched_any_process = true;
        match inspect_fd_dir(&entry.path().join("fd")) {
            FdScan::Log(p) => return AccessLogProbe::Found(p),
            FdScan::DevNull => { saw_dev_null_as_log = true; }
            FdScan::Nothing => {}
        }
    }
    match (matched_any_process, saw_dev_null_as_log) {
        (true, true) => AccessLogProbe::DisabledToDevNull,
        (true, false) => AccessLogProbe::NoLogFd,
        (false, _) => AccessLogProbe::NotRunning,
    }
}

enum FdScan {
    Log(PathBuf),
    DevNull,
    Nothing,
}

fn inspect_fd_dir(fd_dir: &Path) -> FdScan {
    let Ok(entries) = std::fs::read_dir(fd_dir) else {
        return FdScan::Nothing;
    };
    let mut saw_dev_null_matching_log = false;
    for entry in entries.flatten() {
        let Ok(link_target) = std::fs::read_link(entry.path()) else { continue };
        let s = link_target.to_string_lossy();
        // Log route to /dev/null — the operator explicitly disabled it.
        // Note we only flag this when the fd looks like it was *intended*
        // for the access log: apache opens /dev/null with O_WRONLY from
        // the same code path it would open a real log file, but nothing
        // else in our match list opens /dev/null for write during steady
        // state. Still heuristic, but good enough for UI messaging.
        if s == "/dev/null" {
            saw_dev_null_matching_log = true;
            continue;
        }
        if !is_plausible_access_log(&link_target) {
            continue;
        }
        if link_target.is_file() {
            return FdScan::Log(link_target);
        }
    }
    if saw_dev_null_matching_log {
        FdScan::DevNull
    } else {
        FdScan::Nothing
    }
}

/// Linux-only: scan `/proc/*/comm` for a process whose name matches any of
/// `process_names`, then walk its `/proc/<pid>/fd/*` symlinks looking for
/// an open file whose resolved path is an access log. "Access log" = the
/// basename contains "access" and the file is outside transient
/// directories (/dev, /proc, /tmp, /run). Returns the first match.
///
/// This approach works regardless of how Apache/nginx was configured —
/// we're asking the kernel what the live process is actually writing to.
fn find_access_log_via_running_process(process_names: &[&str]) -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let proc_root = Path::new("/proc");
    if !proc_root.exists() {
        return None;
    }
    let entries = std::fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        // Only numeric entries are process dirs.
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        let Ok(comm) = std::fs::read_to_string(&comm_path) else { continue };
        let comm = comm.trim().to_lowercase();
        let matches = process_names.iter().any(|needle| comm == *needle);
        if !matches {
            continue;
        }
        if let Some(log) = scan_fd_for_access_log(&entry.path().join("fd")) {
            return Some(log);
        }
    }
    None
}

fn scan_fd_for_access_log(fd_dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(fd_dir).ok()?;
    for entry in entries.flatten() {
        let link_target = match std::fs::read_link(entry.path()) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !is_plausible_access_log(&link_target) {
            continue;
        }
        // Confirm the target is a regular file the agent can actually open.
        if link_target.is_file() {
            return Some(link_target);
        }
    }
    None
}

fn is_plausible_access_log(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with("/dev/")
        || s.starts_with("/proc/")
        || s.starts_with("/tmp/")
        || s.starts_with("/run/")
        || s.contains("socket:[")
        || s.contains("anon_inode:")
        || s.contains("pipe:[")
    {
        return false;
    }
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else { return false };
    let low = base.to_ascii_lowercase();
    // Match access, access.log, access_log, other_vhosts_access.log,
    // access.log.1 (rotated but still-open), etc.
    low.contains("access") && (low.contains("log") || low.contains(".log"))
}

/// Discover traefik access log from common host paths. Traefik v2+ writes
/// CLF access logs when `accessLog.filePath` is configured; the usual
/// deploy places them under `/var/log/traefik`. JSON-formatted access
/// logs are not covered by the current CLF regex and are skipped by the
/// parser.
fn find_traefik_access_log() -> Option<PathBuf> {
    let candidates = [
        "/var/log/traefik/access.log",
        "/var/log/traefik.log",
        "/opt/traefik/log/access.log",
        "/etc/traefik/log/access.log",
    ];
    for c in &candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

// ───── Containerised web-server discovery (Docker, Compose, Swarm) ─────
//
// nginx/apache/traefik deployed in a container can still expose their
// access log to the host if the operator bind-mounts a log directory
// (the by-far most common pattern: `-v /var/log/nginx-host:/var/log/nginx`).
// We inspect every running container, match the image, and — when the
// relevant in-container log directory is bind-mounted — add the *host*
// path to the scanner's source list. Docker Swarm tasks show up here too
// since they're regular Docker containers on the local node.
//
// Out of scope for this pass (containers that write access logs only to
// stdout — we would need to stream `docker logs --since=7d` — and the
// traefik JSON access-log format — needs a non-regex parser). Both are
// tracked for a follow-up release.

struct ContainerLogHit {
    server_type: String, // "nginx" | "apache" | "traefik"
    host_path: PathBuf,  // host-side path to the access log file
    container_hint: String, // image/name for log attribution
}

/// Public wrapper: classify a container image as a known web server
/// ("nginx" / "apache" / "traefik") or return None. Used by the
/// Stream Web collector to decide which containers to tail.
pub fn classify_web_image_public(image: &str) -> Option<&'static str> {
    classify_web_image(image)
}

/// Inspect a container's args/env/cmd for telltale signs that access
/// logging is disabled — `/dev/null` redirection or `access_log off`
/// -style flags. Used by the Stream Web discovery loop to mark a
/// classified container as "running but no logs" in the capability
/// flags the UI reads.
pub fn container_logs_disabled(inspect: &serde_json::Value) -> bool {
    let mut flat: Vec<String> = Vec::new();
    if let Some(arr) = inspect["Args"].as_array() {
        for v in arr {
            if let Some(s) = v.as_str() { flat.push(s.to_string()); }
        }
    }
    for key in ["Cmd", "Env", "Entrypoint"].iter() {
        if let Some(arr) = inspect["Config"][*key].as_array() {
            for v in arr {
                if let Some(s) = v.as_str() { flat.push(s.to_string()); }
            }
        }
    }
    let joined = flat.join(" ").to_ascii_lowercase();
    joined.contains("/dev/null")
        || joined.contains("accesslog=off")
        || joined.contains("traefik_accesslog=false")
        || joined.contains("access_log off")
}

/// Pure-sync, Docker-free variant of `collect_log_sources()`. Safe to
/// call from any context — used by the always-on Stream Web discovery
/// loop which runs inside a tokio context and therefore cannot safely
/// nest a runtime. Caller handles container discovery via the async
/// docker API directly.
///
/// A previous "public" wrapper that forwarded to `collect_log_sources()`
/// existed here but was removed: internally it nested tokio runtimes
/// (via the container-discovery path) and would panic if called from
/// an async context.
pub fn host_file_log_sources() -> Vec<(String, PathBuf)> {
    let mut sources: Vec<(String, PathBuf)> = Vec::new();
    if let Some(p) = find_nginx_access_log() {
        sources.push(("nginx".to_string(), p));
    }
    if let Some(p) = find_apache_access_log() {
        sources.push(("apache".to_string(), p));
    }
    if let Some(p) = find_traefik_access_log() {
        sources.push(("traefik".to_string(), p));
    }
    sources
}

fn classify_web_image(image: &str) -> Option<&'static str> {
    let img = image.to_ascii_lowercase();
    // Match the image tail so "registry.example.com/library/nginx:1.25" hits.
    let tail = img.rsplit('/').next().unwrap_or(&img);
    if tail.contains("nginx") {
        Some("nginx")
    } else if tail.contains("openresty") {
        Some("nginx")
    } else if tail.contains("apache") || tail.contains("httpd") {
        Some("apache")
    } else if tail.contains("traefik") {
        Some("traefik")
    } else if tail.contains("wordpress") && !tail.contains("fpm") {
        // Official `wordpress` image embeds Apache 2.4 (see Docker Hub
        // "wordpress" library). The `-fpm` variants ship PHP-FPM only and
        // sit behind a separate nginx/apache container that we classify
        // on its own — so don't claim those here.
        Some("apache")
    } else if tail.contains("bitrix") && !tail.contains("fpm") {
        // Bitrix's official image also bundles Apache; same fpm exception.
        Some("apache")
    } else {
        None
    }
}

/// The in-container log directories we know how to map back to a host
/// path. Each entry is (server_type, container_dest_path, default_access_filename).
const CONTAINER_LOG_DESTS: &[(&str, &str, &[&str])] = &[
    ("nginx", "/var/log/nginx", &["access.log"]),
    ("apache", "/var/log/apache2", &["access.log", "other_vhosts_access.log"]),
    ("apache", "/var/log/httpd", &["access_log", "access.log"]),
    // Traefik commonly uses either of these mount points; file name depends
    // on the operator's config. We try the typical defaults.
    ("traefik", "/var/log/traefik", &["access.log"]),
    ("traefik", "/logs", &["access.log"]),
    ("traefik", "/data/logs", &["access.log"]),
    ("traefik", "/etc/traefik/log", &["access.log"]),
];

fn discover_containerised_web_logs() -> Vec<ContainerLogHit> {
    // The rest of the forensic scan runs on a synchronous OS thread, so
    // we spin up a short-lived current-thread tokio runtime for the two
    // Docker socket round-trips we need. Returns empty on any failure —
    // discovery is best-effort and must never block the scan.
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build() {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(%e, "docker discovery: failed to build tokio runtime");
            return Vec::new();
        }
    };
    rt.block_on(async { discover_containerised_web_logs_async().await })
}

async fn discover_containerised_web_logs_async() -> Vec<ContainerLogHit> {
    let containers = match crate::process::docker::list_running_containers().await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(%e, "docker discovery: list_running_containers failed");
            return Vec::new();
        }
    };

    let mut hits: Vec<ContainerLogHit> = Vec::new();
    for container in containers {
        let id = match container["Id"].as_str() {
            Some(s) => s.to_string(),
            None => continue,
        };
        let image = container["Image"].as_str().unwrap_or_default();
        let expected = match classify_web_image(image) {
            Some(s) => s,
            None => continue,
        };

        let inspect = match crate::process::docker::inspect_container(&id).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(%id, %e, "docker discovery: inspect failed");
                continue;
            }
        };
        let mounts = match inspect["Mounts"].as_array() {
            Some(arr) => arr,
            None => continue,
        };

        let names = container["Names"].as_array().map(|a| {
            a.iter()
                .filter_map(|n| n.as_str().map(|s| s.trim_start_matches('/').to_string()))
                .collect::<Vec<_>>()
        }).unwrap_or_default();
        let attribution = names.first().cloned().unwrap_or_else(|| image.to_string());

        for mount in mounts {
            let dest = mount["Destination"].as_str().unwrap_or("");
            let source = mount["Source"].as_str().unwrap_or("");
            if source.is_empty() {
                continue;
            }
            // Find a CONTAINER_LOG_DESTS row whose server_type matches the
            // classified image and whose dest path is a prefix of — or equal
            // to — this mount's destination.
            for (server_type, dest_dir, files) in CONTAINER_LOG_DESTS {
                if *server_type != expected { continue }
                // Either the mount exactly targets the log dir, or the
                // log dir sits under the mount.
                let dest_trim = dest.trim_end_matches('/');
                let dir_trim = dest_dir.trim_end_matches('/');
                let rel_prefix: Option<&str> = if dest_trim == dir_trim {
                    Some("")
                } else if let Some(stripped) = dir_trim.strip_prefix(&format!("{dest_trim}/")) {
                    Some(stripped)
                } else {
                    None
                };
                let Some(rel) = rel_prefix else { continue };
                for file in *files {
                    let mut candidate = PathBuf::from(source);
                    if !rel.is_empty() {
                        candidate.push(rel);
                    }
                    candidate.push(file);
                    if candidate.exists() {
                        hits.push(ContainerLogHit {
                            server_type: (*server_type).to_string(),
                            host_path: candidate,
                            container_hint: attribution.clone(),
                        });
                        // One server_type hit per container is enough.
                        break;
                    }
                }
            }
        }
    }

    hits
}

// ───── Historical access-log forensics (Total plan) ─────

/// Extended parser: returns the full row needed for forensic reports.
struct ForensicEntry {
    ts: Timestamp,
    ip: String,
    method: String,
    path: String,
    status: u16,
}

/// Build a regex that exposes remote-ip + timestamp in addition to method/path/status.
fn build_forensic_regex() -> Regex {
    Regex::new(
        r#"^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-)"#
    ).expect("Invalid forensic access log regex")
}

fn parse_forensic_line(re: &Regex, line: &str) -> Option<ForensicEntry> {
    let caps = re.captures(line)?;
    let ip = caps.get(1)?.as_str().to_string();
    let ts_raw = caps.get(2)?.as_str();
    let method = caps.get(3)?.as_str().to_string();
    let mut path = caps.get(4)?.as_str().to_string();
    let status: u16 = caps.get(5)?.as_str().parse().ok()?;
    // Strip query string for grouping
    if let Some(q) = path.find('?') {
        path.truncate(q);
    }
    // Apache/nginx combined: "20/Apr/2026:10:12:34 +0000"
    let ts = clock::parse_clf(ts_raw)?;
    Some(ForensicEntry { ts, ip, method, path, status })
}

/// Enumerate a primary access log and its rotated siblings
/// (e.g. access.log + access.log.1 + access.log.2.gz …). Returns a list
/// of (path, is_gzipped) sorted newest-first using the numeric suffix.
fn enumerate_rotated_logs(primary: &Path) -> Vec<(PathBuf, bool)> {
    let mut out: Vec<(PathBuf, bool)> = Vec::new();
    let parent = match primary.parent() {
        Some(p) => p,
        None => return out,
    };
    let base = match primary.file_name().and_then(|f| f.to_str()) {
        Some(n) => n.to_string(),
        None => return out,
    };

    // Current file first
    if primary.exists() {
        out.push((primary.to_path_buf(), false));
    }

    let Ok(entries) = std::fs::read_dir(parent) else {
        return out;
    };
    for ent in entries.flatten() {
        let name = match ent.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if name == base {
            continue;
        }
        // Match "<base>.<N>" or "<base>.<N>.gz"
        if !name.starts_with(&format!("{base}.")) {
            continue;
        }
        let rest = &name[base.len() + 1..];
        let gz = rest.ends_with(".gz");
        let numeric_part = rest.trim_end_matches(".gz");
        if numeric_part.chars().all(|c| c.is_ascii_digit()) && !numeric_part.is_empty() {
            out.push((ent.path(), gz));
        }
    }

    // Sort so that newest (lowest suffix) comes first after the current file.
    out.sort_by(|a, b| {
        let score = |p: &PathBuf| -> i64 {
            if p == primary {
                return -1;
            }
            let n = p.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let rest = n.strip_prefix(&format!("{base}.")).unwrap_or("");
            let numeric = rest.trim_end_matches(".gz");
            numeric.parse::<i64>().unwrap_or(i64::MAX)
        };
        score(&a.0).cmp(&score(&b.0))
    });
    out
}

/// Iterate every line of a (possibly gzipped) access log, calling `visit` for each
/// parsed entry. Stops walking older files once `visit` returns `false` — typically
/// signalling the caller has seen entries older than the requested cutoff.
fn walk_log_file<F>(path: &Path, gzipped: bool, re: &Regex, visit: &mut F) -> bool
where
    F: FnMut(ForensicEntry) -> bool,
{
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return true,
    };
    let reader: Box<dyn BufRead> = if gzipped {
        Box::new(BufReader::new(GzDecoder::new(file)))
    } else {
        Box::new(BufReader::new(file))
    };
    for line in reader.lines().flatten() {
        if let Some(entry) = parse_forensic_line(re, &line) {
            if !visit(entry) {
                return false;
            }
        }
    }
    true
}

fn collect_log_sources() -> Vec<(String, PathBuf)> {
    let mut sources: Vec<(String, PathBuf)> = Vec::new();
    if let Some(p) = find_nginx_access_log() {
        sources.push(("nginx".to_string(), p));
    }
    if let Some(p) = find_apache_access_log() {
        sources.push(("apache".to_string(), p));
    }
    if let Some(p) = find_traefik_access_log() {
        sources.push(("traefik".to_string(), p));
    }

    // Containers (Docker/Compose/Swarm) — discover bind-mounted access logs
    // on the host filesystem. Never blocks the caller if Docker is absent.
    for hit in discover_containerised_web_logs() {
        tracing::info!(
            container = %hit.container_hint,
            server = %hit.server_type,
            path = %hit.host_path.display(),
            "Discovered containerised access log via bind mount",
        );
        sources.push((hit.server_type, hit.host_path));
    }

    // Deduplicate by canonical host path so a container log that duplicates
    // a host-installed server's path isn't scanned twice.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    sources.retain(|(_, p)| {
        let key = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        seen.insert(key)
    });
    sources
}

/// Aggregated info about a single error-producing client IP.
#[derive(Default)]
struct IpErrorAgg {
    total: u64,
    count_4xx: u64,
    count_5xx: u64,
    statuses: HashMap<u16, u64>,
    first_seen: Option<Timestamp>,
    last_seen: Option<Timestamp>,
}

/// Enumerate every rotated log file across every detected server type.
/// Returns a flat list [(path, gzipped)].
fn enumerate_all_rotated_logs() -> Vec<(PathBuf, bool)> {
    let mut files: Vec<(PathBuf, bool)> = Vec::new();
    for (_server_type, primary) in collect_log_sources() {
        files.extend(enumerate_rotated_logs(&primary));
    }
    files
}

// ───── Background forensic scan (Total plan, chunked download) ─────
//
// The full 7-day two-pass scan can easily exceed the 30s agent-command
// budget on busy hosts. We run it as a background job that writes the
// finished JSON report to a temp file on the agent host; the UI drives
// the lifecycle via START/STATUS/FETCH/DELETE commands. FETCH returns
// base64-encoded chunks so the command round-trip stays small and
// transport-safe.

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ForensicProgress {
    phase: String,
    files_done: u32,
    files_total: u32,
    lines_scanned: u64,
    offender_count: u64,
}

impl ForensicProgress {
    fn new() -> Self {
        Self {
            phase: "pending".into(),
            files_done: 0,
            files_total: 0,
            lines_scanned: 0,
            offender_count: 0,
        }
    }
}

enum ForensicState {
    Running(ForensicProgress),
    Done { size_bytes: u64, progress: ForensicProgress },
    Error { message: String },
}

struct ForensicJob {
    temp_path: PathBuf,
    state: Mutex<ForensicState>,
    created_at: Instant,
    /// TASK-038-E — flipped to true by `forensic_delete` (or by
    /// `sweep_forensic_jobs` when evicting a still-Running entry).
    /// `run_forensic_scan` checks this between files; on cancel it
    /// stops scanning and the temp file is removed by the caller.
    /// Without this, a multi-GB log scan would keep eating CPU + IO
    /// long after the user navigated away.
    cancelled: Arc<AtomicBool>,
}

/// Global job registry. Jobs live only as long as the agent process — on
/// restart we sweep the temp dir for stale files (see `cleanup_stale_forensic_files`).
static FORENSIC_JOBS: Mutex<Option<HashMap<String, Arc<ForensicJob>>>> = Mutex::new(None);

/// Hard cap on tracked forensic jobs. Without it a misbehaving client (or
/// browser tab that never calls DELETE) could keep the map growing for as
/// long as the agent runs.
const FORENSIC_JOB_MAX: usize = 100;
/// Sweep entries older than this on every START call. The temp file is
/// already reaped by `cleanup_stale_forensic_files` on the same cadence,
/// so this just keeps the in-memory handle in sync.
const FORENSIC_JOB_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// Drop jobs that have outlived `FORENSIC_JOB_TTL`, then enforce the cap by
/// evicting oldest-first. Called from `start_forensic_scan` before insert.
fn sweep_forensic_jobs(map: &mut HashMap<String, Arc<ForensicJob>>) {
    let now = Instant::now();
    let mut to_remove: Vec<String> = Vec::new();
    for (id, job) in map.iter() {
        if now.duration_since(job.created_at) > FORENSIC_JOB_TTL {
            to_remove.push(id.clone());
        }
    }
    for id in to_remove {
        if let Some(job) = map.remove(&id) {
            // TASK-038-E — if still running, signal the scan thread.
            job.cancelled.store(true, Ordering::Relaxed);
            let _ = std::fs::remove_file(&job.temp_path);
        }
    }
    while map.len() >= FORENSIC_JOB_MAX {
        let oldest = map
            .iter()
            .min_by_key(|(_, j)| j.created_at)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                if let Some(job) = map.remove(&k) {
                    job.cancelled.store(true, Ordering::Relaxed);
                    let _ = std::fs::remove_file(&job.temp_path);
                }
            }
            None => break,
        }
    }
}

fn forensic_jobs() -> std::sync::MutexGuard<'static, Option<HashMap<String, Arc<ForensicJob>>>> {
    let mut guard = FORENSIC_JOBS.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(HashMap::new());
    }
    guard
}

fn forensic_temp_dir() -> PathBuf {
    std::env::temp_dir()
}

/// Best-effort cleanup of orphaned report files. Called on agent start and
/// lazily on START. Anything older than 6 hours is fair game.
pub fn cleanup_stale_forensic_files() {
    let Ok(entries) = std::fs::read_dir(forensic_temp_dir()) else { return };
    for entry in entries.flatten() {
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        // the report, and the `.json.tmp` a crash during its write left (private, but 6 h is enough)
        if !name.starts_with("vezha-forensic-")
            || !(name.ends_with(".json") || name.ends_with(".json.tmp"))
        {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            let stale = meta
                .modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|e| e > Duration::from_secs(6 * 3600))
                .unwrap_or(false);
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

fn update_progress<F: FnOnce(&mut ForensicProgress)>(job: &ForensicJob, f: F) {
    let mut guard = job.state.lock().unwrap_or_else(|e| e.into_inner());
    if let ForensicState::Running(p) = &mut *guard {
        f(p);
    }
}

/// Kick off a background scan. Returns a small JSON with the report_id.
/// Returns immediately even if the scan takes minutes.
pub fn start_forensic_scan(days: u32) -> serde_json::Value {
    cleanup_stale_forensic_files();
    let report_id = Uuid::new_v4().to_string();
    let temp_path = forensic_temp_dir().join(format!("vezha-forensic-{report_id}.json"));
    let job = Arc::new(ForensicJob {
        temp_path: temp_path.clone(),
        state: Mutex::new(ForensicState::Running(ForensicProgress::new())),
        created_at: Instant::now(),
        cancelled: Arc::new(AtomicBool::new(false)),
    });
    {
        let mut guard = forensic_jobs();
        let map = guard.as_mut().expect("forensic_jobs init");
        // Sweep stale entries before inserting so abandoned reports
        // can't accumulate over the agent's lifetime.
        sweep_forensic_jobs(map);
        map.insert(report_id.clone(), job.clone());
    }

    let days = days.clamp(1, 30);
    std::thread::spawn(move || {
        match run_forensic_scan(&job, days) {
            Ok(size) => {
                let progress = match &*job.state.lock().unwrap_or_else(|e| e.into_inner()) {
                    ForensicState::Running(p) => p.clone(),
                    _ => ForensicProgress::new(),
                };
                let mut guard = job.state.lock().unwrap_or_else(|e| e.into_inner());
                *guard = ForensicState::Done { size_bytes: size, progress };
            }
            Err(e) => {
                let mut guard = job.state.lock().unwrap_or_else(|e| e.into_inner());
                *guard = ForensicState::Error { message: e };
                // Best-effort cleanup on error (and of what a failed write left, which is private)
                let _ = std::fs::remove_file(&job.temp_path);
                let _ = std::fs::remove_file(crate::tls::temp_sibling(&job.temp_path));
            }
        }
    });

    serde_json::json!({ "reportId": report_id })
}

/// Poll a running job.
pub fn forensic_status(report_id: &str) -> serde_json::Value {
    let guard = forensic_jobs();
    let job = match guard.as_ref().and_then(|m| m.get(report_id)) {
        Some(j) => j.clone(),
        None => return serde_json::json!({
            "reportId": report_id,
            "status": "unknown",
            "error": "report not found",
        }),
    };
    let state = job.state.lock().unwrap_or_else(|e| e.into_inner());
    match &*state {
        ForensicState::Running(p) => serde_json::json!({
            "reportId": report_id,
            "status": "running",
            "progress": p,
        }),
        ForensicState::Done { size_bytes, progress } => serde_json::json!({
            "reportId": report_id,
            "status": "done",
            "sizeBytes": size_bytes,
            "progress": progress,
        }),
        ForensicState::Error { message } => serde_json::json!({
            "reportId": report_id,
            "status": "error",
            "error": message,
        }),
    }
}

/// Read up to `max_bytes` from the finished report starting at `offset`,
/// returning a base64 chunk. EOF is reported in the response so the caller
/// can stop polling.
pub fn forensic_fetch(report_id: &str, offset: u64, max_bytes: usize) -> serde_json::Value {
    let max_bytes = max_bytes.clamp(1, 2 * 1024 * 1024); // ≤ 2 MiB per chunk
    let guard = forensic_jobs();
    let job = match guard.as_ref().and_then(|m| m.get(report_id)) {
        Some(j) => j.clone(),
        None => return serde_json::json!({ "error": "report not found" }),
    };
    // Confirm the job is done before letting the caller read.
    {
        let state = job.state.lock().unwrap_or_else(|e| e.into_inner());
        match &*state {
            ForensicState::Running(_) => {
                return serde_json::json!({ "error": "report not ready" });
            }
            ForensicState::Error { message } => {
                return serde_json::json!({ "error": message });
            }
            ForensicState::Done { .. } => {}
        }
    }
    drop(guard);

    let mut file = match File::open(&job.temp_path) {
        Ok(f) => f,
        Err(e) => return serde_json::json!({ "error": format!("open report: {e}") }),
    };
    if let Err(e) = file.seek(SeekFrom::Start(offset)) {
        return serde_json::json!({ "error": format!("seek: {e}") });
    }
    let mut buf = vec![0u8; max_bytes];
    let n = match file.read(&mut buf) {
        Ok(n) => n,
        Err(e) => return serde_json::json!({ "error": format!("read: {e}") }),
    };
    buf.truncate(n);

    let total = std::fs::metadata(&job.temp_path).map(|m| m.len()).unwrap_or(0);
    let eof = offset + n as u64 >= total;

    let data = base64::engine::general_purpose::STANDARD.encode(&buf);
    serde_json::json!({
        "offset": offset,
        "bytesRead": n,
        "totalBytes": total,
        "eof": eof,
        "data": data,
    })
}

/// Delete the temp file + drop the job handle.
pub fn forensic_delete(report_id: &str) -> serde_json::Value {
    let mut guard = forensic_jobs();
    let map = guard.as_mut().expect("forensic_jobs init");
    if let Some(job) = map.remove(report_id) {
        // TASK-038-E — signal the scan thread to stop. If still running,
        // it'll bail at the next per-file check; if already done, this
        // is a no-op.
        job.cancelled.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(&job.temp_path);
        serde_json::json!({ "ok": true })
    } else {
        serde_json::json!({ "ok": true, "note": "report not found" })
    }
}

/// Two-pass forensic scan. Writes the finished report directly to `temp_path`.
///
/// Pass 1 accumulates per-IP 4xx/5xx aggregates in memory — this table is
/// bounded by *distinct offender IPs* (typically tens of thousands at worst)
/// and stays well under a megabyte even for pathological workloads.
///
/// Pass 2 walks the same files again, keeping only the offender IP set and
/// streaming each matching request line through the endpoint aggregator.
/// Nothing per-line is retained beyond what the BTreeMap needs, so memory
/// stays bounded by `offender_count × distinct_endpoints`.
fn run_forensic_scan(job: &Arc<ForensicJob>, days: u32) -> Result<u64, String> {
    let cutoff = clock::minus_days(clock::now(), days as i64);
    let re = build_forensic_regex();
    let files = enumerate_all_rotated_logs();
    let files_total = files.len() as u32;

    update_progress(job, |p| {
        p.phase = "pass1".into();
        p.files_total = files_total;
        p.files_done = 0;
        p.lines_scanned = 0;
    });

    // ── Pass 1: offender IPs + error aggregates ─────────────────────────
    let mut per_ip_errors: HashMap<String, IpErrorAgg> = HashMap::new();
    let mut pass1_lines: u64 = 0;
    let mut pass1_errors: u64 = 0;
    for (idx, (path, gz)) in files.iter().enumerate() {
        if job.cancelled.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let mut local_lines: u64 = 0;
        walk_log_file(path, *gz, &re, &mut |e| {
            local_lines += 1;
            if e.ts < cutoff {
                return true;
            }
            let class = e.status / 100;
            if class != 4 && class != 5 {
                return true;
            }
            pass1_errors += 1;
            let agg = per_ip_errors.entry(e.ip).or_default();
            agg.total += 1;
            if class == 4 { agg.count_4xx += 1 } else { agg.count_5xx += 1 }
            *agg.statuses.entry(e.status).or_insert(0) += 1;
            if agg.first_seen.map(|t| e.ts < t).unwrap_or(true) {
                agg.first_seen = Some(e.ts);
            }
            if agg.last_seen.map(|t| e.ts > t).unwrap_or(true) {
                agg.last_seen = Some(e.ts);
            }
            true
        });
        pass1_lines += local_lines;
        let done = (idx + 1) as u32;
        let lines = pass1_lines;
        let offenders = per_ip_errors.len() as u64;
        update_progress(job, move |p| {
            p.files_done = done;
            p.lines_scanned = lines;
            p.offender_count = offenders;
        });
    }

    if per_ip_errors.is_empty() {
        let json = serde_json::json!({
            "days": days,
            "cutoff": clock::to_rfc3339(cutoff),
            "scannedLines": pass1_lines,
            "errorLines": pass1_errors,
            "ips": [],
            "reports": [],
            "filesScanned": files.iter().map(|(p, _)| p.display().to_string()).collect::<Vec<_>>(),
        });
        return write_report(&job.temp_path, &json);
    }

    // Freeze offender order for downstream merging & presentation.
    let mut ip_summary: Vec<(String, IpErrorAgg)> = per_ip_errors.into_iter().collect();
    ip_summary.sort_by_key(|a| std::cmp::Reverse(a.1.total));
    let offender_set: HashSet<String> = ip_summary.iter().map(|(ip, _)| ip.clone()).collect();

    // ── Pass 2: per-IP endpoint aggregates ──────────────────────────────
    update_progress(job, move |p| {
        p.phase = "pass2".into();
        p.files_done = 0;
    });
    let mut per_ip_endpoints: HashMap<String, BTreeMap<(String, String), EndpointAgg>> =
        HashMap::new();
    let mut pass2_lines: u64 = 0;
    let mut matched_lines: u64 = 0;
    for (idx, (path, gz)) in files.iter().enumerate() {
        if job.cancelled.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let mut local_lines: u64 = 0;
        walk_log_file(path, *gz, &re, &mut |e| {
            local_lines += 1;
            if e.ts < cutoff { return true }
            if !offender_set.contains(&e.ip) { return true }
            matched_lines += 1;
            let ip_map = per_ip_endpoints.entry(e.ip).or_default();
            let key = (e.method, e.path);
            let agg = ip_map.entry(key).or_default();
            agg.count += 1;
            *agg.statuses.entry(e.status).or_insert(0) += 1;
            if agg.first_seen.map(|t| e.ts < t).unwrap_or(true) {
                agg.first_seen = Some(e.ts);
            }
            if agg.last_seen.map(|t| e.ts > t).unwrap_or(true) {
                agg.last_seen = Some(e.ts);
            }
            true
        });
        pass2_lines += local_lines;
        let done = (idx + 1) as u32;
        let lines = pass1_lines + pass2_lines;
        update_progress(job, move |p| {
            p.files_done = done;
            p.lines_scanned = lines;
        });
    }

    update_progress(job, |p| p.phase = "finalize".into());

    // ── Serialize the report ─────────────────────────────────────────────
    let ips_json: Vec<serde_json::Value> = ip_summary
        .iter()
        .map(|(ip, agg)| {
            let mut statuses: Vec<(u16, u64)> =
                agg.statuses.iter().map(|(s, c)| (*s, *c)).collect();
            statuses.sort_by_key(|a| std::cmp::Reverse(a.1));
            serde_json::json!({
                "ip": ip,
                "total": agg.total,
                "count4xx": agg.count_4xx,
                "count5xx": agg.count_5xx,
                "firstSeen": agg.first_seen.map(clock::to_rfc3339),
                "lastSeen": agg.last_seen.map(clock::to_rfc3339),
                "topStatuses": statuses.into_iter().take(5)
                    .map(|(s, c)| serde_json::json!({"status": s, "count": c}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();

    let reports_json: Vec<serde_json::Value> = ip_summary
        .iter()
        .map(|(ip, _)| {
            let endpoints = per_ip_endpoints.get(ip);
            let mut rows: Vec<serde_json::Value> = endpoints
                .map(|m| m.iter()
                    .map(|((method, path), agg)| {
                        let mut statuses: Vec<(u16, u64)> =
                            agg.statuses.iter().map(|(s, c)| (*s, *c)).collect();
                        statuses.sort_by_key(|a| std::cmp::Reverse(a.1));
                        let top_status = statuses.first().map(|s| s.0).unwrap_or(0);
                        serde_json::json!({
                            "method": method,
                            "path": path,
                            "count": agg.count,
                            "topStatus": top_status,
                            "statuses": statuses.into_iter()
                                .map(|(s, c)| serde_json::json!({"status": s, "count": c}))
                                .collect::<Vec<_>>(),
                            "firstSeen": agg.first_seen.map(clock::to_rfc3339),
                            "lastSeen": agg.last_seen.map(clock::to_rfc3339),
                        })
                    })
                    .collect::<Vec<_>>())
                .unwrap_or_default();
            rows.sort_by(|a, b| {
                b.get("count").and_then(|v| v.as_u64()).unwrap_or(0)
                    .cmp(&a.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
            });
            let total_requests = rows.iter()
                .map(|r| r.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
                .sum::<u64>();
            serde_json::json!({
                "ip": ip,
                "totalRequests": total_requests,
                "endpoints": rows,
            })
        })
        .collect();

    let json = serde_json::json!({
        "days": days,
        "cutoff": clock::to_rfc3339(cutoff),
        "scannedLines": pass1_lines + pass2_lines,
        "errorLines": pass1_errors,
        "matchedLines": matched_lines,
        "ips": ips_json,
        "reports": reports_json,
        "filesScanned": files.iter().map(|(p, _)| p.display().to_string()).collect::<Vec<_>>(),
    });

    write_report(&job.temp_path, &json)
}

fn write_report(path: &Path, json: &serde_json::Value) -> Result<u64, String> {
    let bytes = serde_json::to_vec(json)
        .map_err(|e| format!("serialise report: {e}"))?;
    // TASK-040-H / VEZHA-23 item 1 — forensic reports contain raw web-log lines (request paths,
    // IPs, user-agents) and are written to the shared temp dir. They go through the agent's one
    // private-file writer, which creates the file 0600 BEFORE the first byte is written (it used
    // to be `File::create`, write, then chmod: world-readable for the whole write).
    crate::tls::write_atomic(path, &bytes)
        .map_err(|e| format!("write report: {e}"))?;
    Ok(bytes.len() as u64)
}

// Legacy per-file scan entry points were removed when the background
// job + chunked fetch flow replaced them. Nothing outside `run_forensic_scan`
// consumes the old API.
#[derive(Default)]
struct EndpointAgg {
    count: u64,
    statuses: HashMap<u16, u64>,
    first_seen: Option<Timestamp>,
    last_seen: Option<Timestamp>,
}

#[cfg(test)]
mod qa23_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_web_image_matches_official_tags() {
        assert_eq!(classify_web_image("nginx"), Some("nginx"));
        assert_eq!(classify_web_image("nginx:1.25"), Some("nginx"));
        assert_eq!(classify_web_image("registry.example.com/library/nginx:1.25"), Some("nginx"));
        assert_eq!(classify_web_image("openresty/openresty:1.21.4.1"), Some("nginx"));
        assert_eq!(classify_web_image("httpd:2.4"), Some("apache"));
        assert_eq!(classify_web_image("apache:latest"), Some("apache"));
        assert_eq!(classify_web_image("traefik:v3.1"), Some("traefik"));
        assert_eq!(classify_web_image("traefik"), Some("traefik"));
    }

    #[test]
    fn classify_web_image_catches_wordpress_apache_variants() {
        // Default `wordpress` image embeds Apache — previously missed.
        assert_eq!(classify_web_image("wordpress"), Some("apache"));
        assert_eq!(classify_web_image("wordpress:latest"), Some("apache"));
        assert_eq!(classify_web_image("wordpress:6.4-php8.2-apache"), Some("apache"));
        // Bitrix official apache image
        assert_eq!(classify_web_image("bitrix/bitrix:latest"), Some("apache"));
    }

    #[test]
    fn classify_web_image_excludes_fpm_variants() {
        // fpm variants have no web server inside — a separate nginx/apache
        // container fronts them and gets classified on its own.
        assert_eq!(classify_web_image("wordpress:php8.2-fpm"), None);
        assert_eq!(classify_web_image("wordpress:6.4-fpm-alpine"), None);
        assert_eq!(classify_web_image("bitrix/bitrix:fpm"), None);
    }

    #[test]
    fn classify_web_image_ignores_unknown_images() {
        assert_eq!(classify_web_image("postgres:16"), None);
        assert_eq!(classify_web_image("redis:7-alpine"), None);
        assert_eq!(classify_web_image("mariadb:10.11"), None);
        assert_eq!(classify_web_image(""), None);
    }

    #[test]
    fn is_plausible_access_log_accepts_real_paths() {
        assert!(is_plausible_access_log(Path::new("/var/log/apache2/access.log")));
        assert!(is_plausible_access_log(Path::new("/var/log/httpd/access_log")));
        assert!(is_plausible_access_log(Path::new("/var/log/nginx/access.log")));
        assert!(is_plausible_access_log(Path::new("/opt/myapp/logs/access.log.1")));
        assert!(is_plausible_access_log(Path::new(
            "/var/log/apache2/other_vhosts_access.log"
        )));
    }

    #[test]
    fn is_plausible_access_log_rejects_transient_and_non_logs() {
        // Transient/virtual paths we never want to tail.
        assert!(!is_plausible_access_log(Path::new("/dev/null")));
        assert!(!is_plausible_access_log(Path::new("/dev/stderr")));
        assert!(!is_plausible_access_log(Path::new("/proc/self/status")));
        assert!(!is_plausible_access_log(Path::new("/tmp/scratch.log")));
        assert!(!is_plausible_access_log(Path::new("/run/nginx.pid")));
        // Non-access-log open files (error log, config) shouldn't match.
        assert!(!is_plausible_access_log(Path::new("/var/log/nginx/error.log")));
        assert!(!is_plausible_access_log(Path::new("/etc/nginx/nginx.conf")));
        // Kernel pseudo-fds that sometimes appear in /proc/<pid>/fd
        // (symlink targets like "socket:[12345]"). We never want these.
        assert!(!is_plausible_access_log(Path::new("socket:[12345]")));
        assert!(!is_plausible_access_log(Path::new("anon_inode:[eventpoll]")));
        assert!(!is_plausible_access_log(Path::new("pipe:[67890]")));
    }

    #[test]
    fn container_logs_disabled_detects_dev_null_in_args() {
        // Traefik configured with --accesslog.filepath=/dev/null
        let v = serde_json::json!({
            "Args": ["--accesslog=true", "--accesslog.filepath=/dev/null"],
            "Config": { "Cmd": [], "Env": [], "Entrypoint": ["traefik"] }
        });
        assert!(container_logs_disabled(&v));
    }

    #[test]
    fn container_logs_disabled_detects_accesslog_off_env() {
        // Traefik env-var form
        let v = serde_json::json!({
            "Args": [],
            "Config": {
                "Cmd": null,
                "Env": ["TRAEFIK_ACCESSLOG=false", "HOSTNAME=edge"],
                "Entrypoint": ["traefik"]
            }
        });
        assert!(container_logs_disabled(&v));
    }

    #[test]
    fn container_logs_disabled_detects_nginx_access_log_off() {
        // nginx image with a custom command redirecting logs
        let v = serde_json::json!({
            "Args": [],
            "Config": {
                "Cmd": ["nginx", "-g", "access_log off; daemon off;"],
                "Env": [],
                "Entrypoint": []
            }
        });
        assert!(container_logs_disabled(&v));
    }

    #[test]
    fn container_logs_disabled_is_false_for_normal_configs() {
        // Vanilla wordpress image — no log redirection at all
        let v = serde_json::json!({
            "Args": ["apache2-foreground"],
            "Config": {
                "Cmd": ["apache2-foreground"],
                "Env": ["WORDPRESS_DB_HOST=db", "PATH=/usr/local/bin"],
                "Entrypoint": null
            }
        });
        assert!(!container_logs_disabled(&v));
    }

    #[test]
    fn container_logs_disabled_handles_missing_fields() {
        // Defensive: inspect payload without the expected keys at all
        let v = serde_json::json!({});
        assert!(!container_logs_disabled(&v));
    }
}
