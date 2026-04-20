use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use regex::Regex;

use crate::grpc::proto::{WebStatsEntry, WebTopUrl};

/// Cached web stats entries, read by build_sample().
pub static WEB_STATS_CACHE: Mutex<Vec<WebStatsEntry>> = Mutex::new(Vec::new());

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
        by_count.sort_by(|a, b| b.1.count.cmp(&a.1.count));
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
/// Discovers nginx/apache access logs, tails them, and updates the cache.
pub fn spawn_web_stats_collector(running: Arc<AtomicBool>) {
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
                if let Ok(mut cache) = WEB_STATS_CACHE.lock() {
                    *cache = entries;
                }
            }

            std::thread::sleep(Duration::from_millis(500));
        }

        // Clear cache on exit
        if let Ok(mut c) = WEB_STATS_CACHE.lock() {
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
    // Handles nginx combined + apache combined, with optional trailing request_time
    // Groups: 1=ip, 2=time, 3=method, 4=path, 5=status, 6=bytes, 7=optional_request_time
    Regex::new(
        r#"^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "[^"]*" "[^"]*"(?: (\d+\.?\d*))?"#
    ).expect("Invalid access log regex")
}

fn parse_access_log_line(re: &Regex, line: &str) -> Option<LogEntry> {
    let caps = re.captures(line)?;
    let status: u16 = caps.get(5)?.as_str().parse().ok()?;
    let bytes_str = caps.get(6)?.as_str();
    let bytes: u64 = if bytes_str == "-" {
        0
    } else {
        bytes_str.parse().unwrap_or(0)
    };
    let response_time_ms: f64 = caps
        .get(7)
        .and_then(|m| m.as_str().parse::<f64>().ok())
        .map(|t| {
            // nginx uses seconds (e.g. 0.002), apache %D uses microseconds
            // Heuristic: if value > 1000, treat as microseconds
            if t > 1000.0 {
                t / 1000.0 // microseconds -> ms
            } else {
                t * 1000.0 // seconds -> ms
            }
        })
        .unwrap_or(0.0);

    let path = caps.get(4)?.as_str().to_string();
    // Normalize query strings away for aggregation
    let path = path.split('?').next().unwrap_or(&path).to_string();

    Some(LogEntry {
        path,
        status,
        bytes,
        response_time_ms,
    })
}

/// Discover nginx access log path from `nginx -T`.
fn find_nginx_access_log() -> Option<PathBuf> {
    // Try nginx -T to get config
    if let Ok(output) = Command::new("nginx").arg("-T").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("access_log") && !trimmed.contains("off") {
                    // access_log /path/to/file format;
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
    // Fallback: common paths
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

/// Discover apache access log from common paths.
fn find_apache_access_log() -> Option<PathBuf> {
    let candidates = [
        "/var/log/apache2/access.log",           // Debian/Ubuntu
        "/var/log/httpd/access_log",              // RHEL/CentOS
        "/var/log/apache2/other_vhosts_access.log",
        "/usr/local/var/log/httpd/access_log",    // macOS Homebrew
    ];
    for c in &candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

// ───── Historical access-log forensics (Total plan) ─────

/// Extended parser: returns the full row needed for forensic reports.
struct ForensicEntry {
    ts: DateTime<Utc>,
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
    let ts = DateTime::parse_from_str(ts_raw, "%d/%b/%Y:%H:%M:%S %z")
        .ok()?
        .with_timezone(&Utc);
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
    let mut sources = Vec::new();
    if let Some(p) = find_nginx_access_log() {
        sources.push(("nginx".to_string(), p));
    }
    if let Some(p) = find_apache_access_log() {
        sources.push(("apache".to_string(), p));
    }
    sources
}

/// Aggregated info about a single error-producing client IP.
#[derive(Default)]
struct IpErrorAgg {
    total: u64,
    count_4xx: u64,
    count_5xx: u64,
    statuses: HashMap<u16, u64>,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
}

/// Enumerate every rotated log file across every detected server type.
/// Returns a flat list [(path, gzipped)] — this is the agent's manifest
/// that the frontend iterates one-call-per-file.
fn enumerate_all_rotated_logs() -> Vec<(PathBuf, bool)> {
    let mut files: Vec<(PathBuf, bool)> = Vec::new();
    for (_server_type, primary) in collect_log_sources() {
        files.extend(enumerate_rotated_logs(&primary));
    }
    files
}

/// Scan exactly one rotated log file for 4xx/5xx IPs within the last `days`.
/// The caller iterates `file_index` from 0 until `done == true`. Each call
/// easily fits inside the default 30s agent-command budget.
pub fn scan_error_ips_file(days: u32, file_index: u32) -> serde_json::Value {
    let cutoff = Utc::now() - chrono::Duration::days(days.max(1) as i64);
    let re = build_forensic_regex();
    let files = enumerate_all_rotated_logs();
    let total = files.len() as u32;

    if total == 0 {
        return serde_json::json!({
            "days": days,
            "cutoff": cutoff.to_rfc3339(),
            "fileIndex": file_index,
            "totalFiles": 0,
            "done": true,
            "filePath": null,
            "scannedLines": 0,
            "errorLines": 0,
            "ips": [],
        });
    }
    if file_index >= total {
        return serde_json::json!({
            "days": days,
            "cutoff": cutoff.to_rfc3339(),
            "fileIndex": file_index,
            "totalFiles": total,
            "done": true,
            "filePath": null,
            "scannedLines": 0,
            "errorLines": 0,
            "ips": [],
        });
    }

    let (ref path, gz) = files[file_index as usize];
    let mut per_ip: HashMap<String, IpErrorAgg> = HashMap::new();
    let mut scanned_lines: u64 = 0;
    let mut error_lines: u64 = 0;

    walk_log_file(path, gz, &re, &mut |e| {
        scanned_lines += 1;
        if e.ts < cutoff {
            return true;
        }
        let class = e.status / 100;
        if class != 4 && class != 5 {
            return true;
        }
        error_lines += 1;
        let agg = per_ip.entry(e.ip.clone()).or_default();
        agg.total += 1;
        if class == 4 {
            agg.count_4xx += 1;
        } else {
            agg.count_5xx += 1;
        }
        *agg.statuses.entry(e.status).or_insert(0) += 1;
        if agg.first_seen.map(|t| e.ts < t).unwrap_or(true) {
            agg.first_seen = Some(e.ts);
        }
        if agg.last_seen.map(|t| e.ts > t).unwrap_or(true) {
            agg.last_seen = Some(e.ts);
        }
        true
    });

    let mut ips: Vec<serde_json::Value> = per_ip
        .into_iter()
        .map(|(ip, agg)| {
            let mut statuses: Vec<(u16, u64)> = agg.statuses.into_iter().collect();
            statuses.sort_by(|a, b| b.1.cmp(&a.1));
            serde_json::json!({
                "ip": ip,
                "total": agg.total,
                "count4xx": agg.count_4xx,
                "count5xx": agg.count_5xx,
                "firstSeen": agg.first_seen.map(|t| t.to_rfc3339()),
                "lastSeen": agg.last_seen.map(|t| t.to_rfc3339()),
                "topStatuses": statuses.into_iter().take(5)
                    .map(|(s, c)| serde_json::json!({"status": s, "count": c}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    ips.sort_by(|a, b| {
        b.get("total").and_then(|v| v.as_u64()).unwrap_or(0)
            .cmp(&a.get("total").and_then(|v| v.as_u64()).unwrap_or(0))
    });

    serde_json::json!({
        "days": days,
        "cutoff": cutoff.to_rfc3339(),
        "fileIndex": file_index,
        "totalFiles": total,
        "done": file_index + 1 >= total,
        "filePath": path.display().to_string(),
        "scannedLines": scanned_lines,
        "errorLines": error_lines,
        "ips": ips,
    })
}

/// Scan exactly one rotated log file for the supplied IP set, emitting the
/// method/path/status table the PDF report needs. Same chunking contract as
/// [`scan_error_ips_file`].
pub fn scan_ip_endpoints_file(
    ips: &[String],
    days: u32,
    file_index: u32,
) -> serde_json::Value {
    let cutoff = Utc::now() - chrono::Duration::days(days.max(1) as i64);
    let re = build_forensic_regex();
    let files = enumerate_all_rotated_logs();
    let total = files.len() as u32;
    let wanted: HashSet<String> = ips.iter().cloned().collect();

    if total == 0 || file_index >= total {
        return serde_json::json!({
            "days": days,
            "cutoff": cutoff.to_rfc3339(),
            "fileIndex": file_index,
            "totalFiles": total,
            "done": true,
            "filePath": null,
            "scannedLines": 0,
            "matchedLines": 0,
            "reports": [],
        });
    }

    let (ref path, gz) = files[file_index as usize];
    let mut per_ip: HashMap<String, BTreeMap<(String, String), EndpointAgg>> = HashMap::new();
    let mut scanned_lines: u64 = 0;
    let mut matched_lines: u64 = 0;

    walk_log_file(path, gz, &re, &mut |e| {
        scanned_lines += 1;
        if e.ts < cutoff {
            return true;
        }
        if !wanted.contains(&e.ip) {
            return true;
        }
        matched_lines += 1;
        let ip_map = per_ip.entry(e.ip.clone()).or_default();
        let key = (e.method.clone(), e.path.clone());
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

    // Emit only IPs that had hits in this file. The frontend merges across
    // chunks, so absent IPs simply contribute nothing to this chunk.
    let reports: Vec<serde_json::Value> = per_ip
        .into_iter()
        .map(|(ip, endpoints)| {
            let mut rows: Vec<serde_json::Value> = endpoints
                .into_iter()
                .map(|((method, path), agg)| {
                    let mut statuses: Vec<(u16, u64)> =
                        agg.statuses.into_iter().collect();
                    statuses.sort_by(|a, b| b.1.cmp(&a.1));
                    let top_status = statuses.first().map(|s| s.0).unwrap_or(0);
                    serde_json::json!({
                        "method": method,
                        "path": path,
                        "count": agg.count,
                        "topStatus": top_status,
                        "statuses": statuses.into_iter()
                            .map(|(s, c)| serde_json::json!({"status": s, "count": c}))
                            .collect::<Vec<_>>(),
                        "firstSeen": agg.first_seen.map(|t| t.to_rfc3339()),
                        "lastSeen": agg.last_seen.map(|t| t.to_rfc3339()),
                    })
                })
                .collect();
            rows.sort_by(|a, b| {
                b.get("count").and_then(|v| v.as_u64()).unwrap_or(0)
                    .cmp(&a.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
            });
            serde_json::json!({
                "ip": ip,
                "totalRequests": rows.iter()
                    .map(|r| r.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
                    .sum::<u64>(),
                "endpoints": rows,
            })
        })
        .collect();

    serde_json::json!({
        "days": days,
        "cutoff": cutoff.to_rfc3339(),
        "fileIndex": file_index,
        "totalFiles": total,
        "done": file_index + 1 >= total,
        "filePath": path.display().to_string(),
        "scannedLines": scanned_lines,
        "matchedLines": matched_lines,
        "reports": reports,
    })
}

#[derive(Default)]
struct EndpointAgg {
    count: u64,
    statuses: HashMap<u16, u64>,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
}
