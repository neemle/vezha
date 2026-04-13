use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
