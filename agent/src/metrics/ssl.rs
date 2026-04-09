use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::grpc::proto::MetricPoint;

struct SslCache {
    metrics: Vec<MetricPoint>,
    scanned_at: Instant,
}

static CACHE: Mutex<Option<SslCache>> = Mutex::new(None);

const RESCAN_INTERVAL: Duration = Duration::from_secs(60);

pub fn collect_ssl_metrics() -> Vec<MetricPoint> {
    let mut guard = CACHE.lock().unwrap();
    if let Some(ref cache) = *guard {
        if cache.scanned_at.elapsed() < RESCAN_INTERVAL {
            return cache.metrics.clone();
        }
    }
    let metrics = scan_all_certificates();
    *guard = Some(SslCache {
        metrics: metrics.clone(),
        scanned_at: Instant::now(),
    });
    metrics
}

fn scan_all_certificates() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();
    let mut seen = HashSet::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // Primary: parse nginx/apache configs for active certs
    let config_certs = discover_certs_from_configs();
    for (vhost, cert_path) in &config_certs {
        if !seen.insert(cert_path.clone()) {
            continue;
        }
        if let Ok(data) = std::fs::read(cert_path) {
            for info in parse_certificates(&data) {
                let days = (info.not_after - now) as f64 / 86400.0;
                let mut labels = build_labels(cert_path, &info);
                labels.insert("vhost".into(), vhost.clone());
                labels.insert("source".into(), "config".into());
                metrics.push(MetricPoint {
                    metric_key: "ssl.days_until_expiry".into(),
                    labels,
                    value: days,
                });
            }
        }
    }

    // Fallback: scan well-known directories for certs not found via config
    for path in discover_cert_dirs() {
        if !seen.insert(path.clone()) {
            continue;
        }
        if let Ok(data) = std::fs::read(&path) {
            for info in parse_certificates(&data) {
                let days = (info.not_after - now) as f64 / 86400.0;
                let mut labels = build_labels(&path, &info);
                labels.insert("source".into(), "scan".into());
                metrics.push(MetricPoint {
                    metric_key: "ssl.days_until_expiry".into(),
                    labels,
                    value: days,
                });
            }
        }
    }

    metrics
}

// ── Config parsers ──────────────────────────────────────────────────

/// Parse nginx and apache configs to extract (vhost, cert_path) pairs.
fn discover_certs_from_configs() -> Vec<(String, PathBuf)> {
    let mut results = Vec::new();
    discover_nginx_certs(&mut results);
    discover_apache_certs(&mut results);
    results
}

/// Parse nginx configs for `ssl_certificate` directives.
/// Handles `include` directives recursively.
fn discover_nginx_certs(results: &mut Vec<(String, PathBuf)>) {
    let config_roots = [
        "/etc/nginx/nginx.conf",
        "/usr/local/etc/nginx/nginx.conf",
        "/opt/homebrew/etc/nginx/nginx.conf",
    ];
    let mut visited = HashSet::new();
    for root in &config_roots {
        let path = Path::new(root);
        if path.exists() {
            parse_nginx_file(path, results, &mut visited);
        }
    }
    // Also scan conf.d, sites-enabled, and vendor dirs directly
    for dir in &[
        "/etc/nginx/conf.d",
        "/etc/nginx/sites-enabled",
        "/etc/nginx/sites-available",
        "/etc/nginx/bx/site_avaliable",
        "/etc/nginx/bx/site_enabled",
        "/etc/nginx/bx/conf",
    ] {
        scan_nginx_dir(Path::new(dir), results, &mut visited);
    }
}

fn scan_nginx_dir(
    dir: &Path,
    results: &mut Vec<(String, PathBuf)>,
    visited: &mut HashSet<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            parse_nginx_file(&path, results, visited);
        }
    }
}

fn parse_nginx_file(
    path: &Path,
    results: &mut Vec<(String, PathBuf)>,
    visited: &mut HashSet<PathBuf>,
) {
    let Ok(canonical) = path.canonicalize() else {
        return;
    };
    if !visited.insert(canonical.clone()) {
        return;
    }
    let Ok(content) = std::fs::read_to_string(&canonical) else {
        return;
    };

    let mut current_server_name = String::new();
    let mut current_cert_path: Option<PathBuf> = None;

    for line in content.lines() {
        let trimmed = line.trim().trim_end_matches(';');

        // Handle include directives
        if let Some(pattern) = trimmed.strip_prefix("include ") {
            let pattern = pattern.trim().trim_matches('"').trim_matches('\'');
            for included in glob_paths(pattern) {
                if included.is_file() {
                    parse_nginx_file(&included, results, visited);
                }
            }
            continue;
        }

        // Track server_name
        if let Some(names) = trimmed.strip_prefix("server_name ") {
            current_server_name = names
                .split_whitespace()
                .next()
                .unwrap_or("_")
                .to_string();
        }

        // Track ssl_certificate (not ssl_certificate_key)
        if let Some(cert) = trimmed.strip_prefix("ssl_certificate ") {
            if !cert.starts_with("ssl_certificate_key") {
                let cert_path = cert.trim().trim_matches('"').trim_matches('\'');
                current_cert_path = Some(PathBuf::from(cert_path));
            }
        }

        // On closing brace, emit any pending cert
        if trimmed == "}" {
            if let Some(ref cp) = current_cert_path {
                if cp.exists() {
                    let vhost = if current_server_name.is_empty() {
                        "_".to_string()
                    } else {
                        current_server_name.clone()
                    };
                    results.push((vhost, cp.clone()));
                }
                current_cert_path = None;
            }
        }
    }

    // Catch cert at EOF (no closing brace)
    if let Some(ref cp) = current_cert_path {
        if cp.exists() {
            let vhost = if current_server_name.is_empty() {
                "_".to_string()
            } else {
                current_server_name.clone()
            };
            results.push((vhost, cp.clone()));
        }
    }
}

/// Parse Apache configs for `SSLCertificateFile` directives.
fn discover_apache_certs(results: &mut Vec<(String, PathBuf)>) {
    let config_roots = [
        "/etc/apache2/apache2.conf",
        "/etc/httpd/conf/httpd.conf",
        "/etc/apache2/httpd.conf",
    ];
    let mut visited = HashSet::new();
    for root in &config_roots {
        let path = Path::new(root);
        if path.exists() {
            parse_apache_file(path, results, &mut visited);
        }
    }
    for dir in &[
        "/etc/apache2/sites-enabled",
        "/etc/apache2/sites-available",
        "/etc/httpd/conf.d",
        "/etc/apache2/conf-enabled",
    ] {
        scan_apache_dir(Path::new(dir), results, &mut visited);
    }
}

fn scan_apache_dir(
    dir: &Path,
    results: &mut Vec<(String, PathBuf)>,
    visited: &mut HashSet<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            parse_apache_file(&path, results, visited);
        }
    }
}

fn parse_apache_file(
    path: &Path,
    results: &mut Vec<(String, PathBuf)>,
    visited: &mut HashSet<PathBuf>,
) {
    let Ok(canonical) = path.canonicalize() else {
        return;
    };
    if !visited.insert(canonical.clone()) {
        return;
    }
    let Ok(content) = std::fs::read_to_string(&canonical) else {
        return;
    };

    let mut current_server_name = String::new();
    let mut current_cert_path: Option<PathBuf> = None;

    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with('#') {
            continue;
        }

        // Handle Include/IncludeOptional
        if let Some(pattern) = trimmed
            .strip_prefix("Include ")
            .or_else(|| trimmed.strip_prefix("IncludeOptional "))
        {
            let pattern = pattern.trim().trim_matches('"');
            for included in glob_paths(pattern) {
                if included.is_file() {
                    parse_apache_file(&included, results, visited);
                }
            }
            continue;
        }

        // Track ServerName
        if let Some(name) = trimmed.strip_prefix("ServerName ") {
            current_server_name = name.trim().to_string();
        }

        // Track SSLCertificateFile
        if let Some(cert) = trimmed.strip_prefix("SSLCertificateFile ") {
            let cert_path = cert.trim().trim_matches('"');
            current_cert_path = Some(PathBuf::from(cert_path));
        }

        // On VirtualHost close, emit
        if trimmed.starts_with("</VirtualHost") {
            if let Some(ref cp) = current_cert_path {
                if cp.exists() {
                    let vhost = if current_server_name.is_empty() {
                        "_".to_string()
                    } else {
                        current_server_name.clone()
                    };
                    results.push((vhost, cp.clone()));
                }
            }
            current_server_name.clear();
            current_cert_path = None;
        }
    }
}

/// Expand glob patterns (e.g., `/etc/nginx/conf.d/*.conf`).
fn glob_paths(pattern: &str) -> Vec<PathBuf> {
    glob::glob(pattern)
        .ok()
        .map(|paths| paths.filter_map(|p| p.ok()).collect())
        .unwrap_or_default()
}

// ── Cert file parsing ───────────────────────────────────────────────

struct CertInfo {
    subject: String,
    issuer: String,
    serial: String,
    not_before: i64,
    not_after: i64,
}

fn build_labels(path: &Path, info: &CertInfo) -> HashMap<String, String> {
    let mut labels = HashMap::new();
    labels.insert("path".into(), path.to_string_lossy().into_owned());
    labels.insert("subject".into(), info.subject.clone());
    labels.insert("issuer".into(), info.issuer.clone());
    labels.insert("serial".into(), info.serial.clone());
    labels.insert("not_before".into(), format_epoch(info.not_before));
    labels.insert("not_after".into(), format_epoch(info.not_after));
    labels
}

fn parse_certificates(data: &[u8]) -> Vec<CertInfo> {
    let mut results = Vec::new();
    if looks_like_pem(data) {
        parse_pem_certs(data, &mut results);
    } else {
        parse_der_cert(data, &mut results);
    }
    results
}

fn looks_like_pem(data: &[u8]) -> bool {
    data.starts_with(b"-----BEGIN")
}

fn parse_pem_certs(data: &[u8], results: &mut Vec<CertInfo>) {
    use x509_parser::pem::Pem;
    for pem in Pem::iter_from_buffer(data).flatten() {
        if pem.label == "CERTIFICATE" {
            parse_der_cert(&pem.contents, results);
        }
    }
}

fn parse_der_cert(data: &[u8], results: &mut Vec<CertInfo>) {
    use x509_parser::prelude::*;
    let Ok((_, cert)) = X509Certificate::from_der(data) else {
        return;
    };
    if is_ca_cert(&cert) {
        return;
    }
    let subject = extract_cn(cert.subject())
        .or_else(|| extract_first_san(&cert))
        .unwrap_or_else(|| "unknown".into());
    let issuer = extract_cn(cert.issuer())
        .unwrap_or_else(|| "unknown".into());
    let serial = format_serial(cert.raw_serial());
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    results.push(CertInfo {
        subject,
        issuer,
        serial,
        not_before,
        not_after,
    });
}

fn is_ca_cert(cert: &x509_parser::certificate::X509Certificate) -> bool {
    cert.basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false)
}

fn extract_cn(name: &x509_parser::x509::X509Name) -> Option<String> {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok().map(String::from))
}

fn extract_first_san(
    cert: &x509_parser::certificate::X509Certificate,
) -> Option<String> {
    use x509_parser::extensions::ParsedExtension;
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(dns) = name
                {
                    return Some(dns.to_string());
                }
            }
        }
    }
    None
}

fn format_serial(raw: &[u8]) -> String {
    raw.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_epoch(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| epoch.to_string())
}

// ── Fallback directory scan ─────────────────────────────────────────

fn discover_cert_dirs() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let dirs: Vec<PathBuf> = if cfg!(target_os = "linux") {
        vec![
            "/etc/letsencrypt/live".into(),
            "/etc/pki/tls/certs".into(),
            "/opt/ssl".into(),
            "/srv/ssl".into(),
        ]
    } else if cfg!(target_os = "macos") {
        vec![
            "/etc/letsencrypt/live".into(),
            "/opt/ssl".into(),
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            "C:\\Certbot\\live".into(),
            "C:\\ssl".into(),
        ]
    } else {
        vec![]
    };

    for dir in &dirs {
        if dir.is_dir() {
            let walker = walkdir::WalkDir::new(dir)
                .max_depth(3)
                .follow_links(true)
                .into_iter()
                .filter_map(|e| e.ok());
            for entry in walker {
                if entry.file_type().is_file() && is_cert_extension(entry.path())
                {
                    files.push(entry.into_path());
                }
            }
        }
    }
    files
}

fn is_cert_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("pem" | "crt" | "cer" | "cert")
    )
}
