use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::grpc::proto::MetricPoint;

struct SslCache {
    metrics: Vec<MetricPoint>,
    scanned_at: Instant,
}

const RESCAN_INTERVAL: Duration = Duration::from_secs(60);

/// The certificate scanner and its cache of the last scan (VEZHA-208 S1: it was a process-wide
/// static, `collect_ssl_metrics()`; the collector adapter owns the instance now).
#[derive(Default)]
pub struct SslScanner {
    cache: Mutex<Option<SslCache>>,
}

impl SslScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// The certificates' days until expiry; a scan (that runs `nginx -T` and reads files) at most once
    /// a minute, the cached points in between.
    pub fn collect(&self) -> Vec<MetricPoint> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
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
}

fn scan_all_certificates() -> Vec<MetricPoint> {
    let mut metrics = Vec::new();
    let mut seen = HashSet::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // Primary: extract certs from running web server configs.
    // Deduplicate by (vhost, subject) — same domain may appear in multiple
    // server blocks, and a PEM may contain leaf + intermediates.
    // We only report the first leaf cert per PEM (the actual server cert).
    for (vhost, cert_path) in discover_certs_from_servers() {
        if !seen.insert(cert_path.clone()) {
            continue;
        }
        if let Ok(data) = std::fs::read(&cert_path) {
            // Only take the first leaf cert (skip intermediates / duplicates)
            if let Some(info) = parse_certificates(&data).into_iter().next() {
                let key = format!("{}:{}", vhost, info.subject);
                if !seen.insert(PathBuf::from(&key)) {
                    continue;
                }
                let days = (info.not_after - now) as f64 / 86400.0;
                let mut labels = build_labels(&cert_path, &info);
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

    // Fallback: scan well-known cert directories
    for path in discover_cert_dirs() {
        if !seen.insert(path.clone()) {
            continue;
        }
        if let Ok(data) = std::fs::read(&path) {
            if let Some(info) = parse_certificates(&data).into_iter().next() {
                let key = format!("scan:{}", info.subject);
                if !seen.insert(PathBuf::from(&key)) {
                    continue;
                }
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

// ── Server config discovery ─────────────────────────────────────────

fn discover_certs_from_servers() -> Vec<(String, PathBuf)> {
    let mut results = Vec::new();
    extract_nginx_certs(&mut results);
    extract_apache_certs(&mut results);
    results
}

/// Run `nginx -T` to dump the full merged config, then parse it.
fn extract_nginx_certs(results: &mut Vec<(String, PathBuf)>) {
    // Find nginx binary — check running process first
    let nginx_bin = find_nginx_binary().unwrap_or_else(|| "nginx".into());
    let output = Command::new(&nginx_bin)
        .arg("-T")
        .output();
    let Ok(output) = output else { return };
    if !output.status.success() {
        return;
    }
    let config = String::from_utf8_lossy(&output.stdout);
    parse_nginx_dump(&config, results);
}

/// Find nginx binary path from /proc or `which`.
fn find_nginx_binary() -> Option<String> {
    // Try /proc on Linux
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let cmdline_path = entry.path().join("cmdline");
            if let Ok(data) = std::fs::read(&cmdline_path) {
                let args: Vec<&[u8]> = data.split(|&b| b == 0).collect();
                if let Some(first) = args.first() {
                    let cmd = String::from_utf8_lossy(first);
                    if cmd.ends_with("nginx") && cmd.contains('/') {
                        // nginx master process — check if it's "nginx: master"
                        let full = String::from_utf8_lossy(&data);
                        if full.contains("master") {
                            return Some(cmd.into_owned());
                        }
                        return Some(cmd.into_owned());
                    }
                }
            }
        }
    }
    // Fallback: which
    Command::new("which")
        .arg("nginx")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Parse `nginx -T` output for ssl_certificate + server_name pairs.
fn parse_nginx_dump(config: &str, results: &mut Vec<(String, PathBuf)>) {
    let mut server_name = String::new();
    let mut cert_path: Option<PathBuf> = None;
    let mut in_server = false;
    let mut brace_depth = 0u32;
    let mut server_brace_depth = 0u32;

    for line in config.lines() {
        let trimmed = line.trim().trim_end_matches(';');

        // Track braces for server block scope
        for ch in line.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => {
                    if brace_depth > 0 {
                        brace_depth -= 1;
                    }
                    if in_server && brace_depth < server_brace_depth {
                        // Exiting server block — emit cert
                        if let Some(ref cp) = cert_path {
                            if cp.exists() {
                                let vhost = if server_name.is_empty() {
                                    "_".into()
                                } else {
                                    server_name.clone()
                                };
                                results.push((vhost, cp.clone()));
                            }
                        }
                        in_server = false;
                        server_name.clear();
                        cert_path = None;
                    }
                }
                _ => {}
            }
        }

        if trimmed.starts_with("server ") || trimmed == "server{" {
            in_server = true;
            server_brace_depth = brace_depth;
            server_name.clear();
            cert_path = None;
        }

        if !in_server {
            continue;
        }

        if let Some(names) = trimmed.strip_prefix("server_name ") {
            server_name = names
                .split_whitespace()
                .find(|n| *n != "_")
                .unwrap_or("_")
                .to_string();
        }

        // ssl_certificate but not ssl_certificate_key
        if trimmed.starts_with("ssl_certificate ")
            && !trimmed.starts_with("ssl_certificate_key")
        {
            if let Some(path) = trimmed
                .strip_prefix("ssl_certificate ")
                .map(|s| s.trim().trim_matches('"').trim_matches('\''))
            {
                cert_path = Some(PathBuf::from(path));
            }
        }
    }
}

/// Run `apachectl -S` or `httpd -S` and parse, then grep configs.
fn extract_apache_certs(results: &mut Vec<(String, PathBuf)>) {
    // Try apache2ctl / apachectl / httpd
    let bins = ["apache2ctl", "apachectl", "httpd"];
    let mut dump = None;
    for bin in &bins {
        if let Ok(output) = Command::new(bin).arg("-t").arg("-D").arg("DUMP_VHOSTS").output() {
            // Some Apache versions write DUMP_VHOSTS to stderr
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            if combined.contains("VirtualHost") || combined.contains("namevhost") {
                dump = Some(combined);
                break;
            }
        }
    }

    // Parse DUMP_VHOSTS for config file paths, then grep those for SSLCertificateFile
    let Some(vhost_dump) = dump else { return };
    let mut config_files = HashSet::new();
    for line in vhost_dump.lines() {
        // Lines like: port 443 namevhost example.com (/etc/apache2/sites-enabled/example.conf:1)
        if let Some(start) = line.find('(') {
            if let Some(end) = line.find(':') {
                if end > start {
                    let path = &line[start + 1..end];
                    config_files.insert(PathBuf::from(path));
                }
            }
        }
    }

    for config_file in config_files {
        let Ok(content) = std::fs::read_to_string(&config_file) else {
            continue;
        };
        let mut server_name = String::new();
        let mut cert_path: Option<PathBuf> = None;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some(name) = trimmed.strip_prefix("ServerName ") {
                server_name = name.trim().to_string();
            }
            if let Some(cert) = trimmed.strip_prefix("SSLCertificateFile ") {
                cert_path = Some(PathBuf::from(cert.trim().trim_matches('"')));
            }
            if trimmed.starts_with("</VirtualHost") {
                if let Some(ref cp) = cert_path {
                    if cp.exists() {
                        let vhost = if server_name.is_empty() {
                            "_".into()
                        } else {
                            server_name.clone()
                        };
                        results.push((vhost, cp.clone()));
                    }
                }
                server_name.clear();
                cert_path = None;
            }
        }
    }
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

fn format_epoch(epoch: i64) -> String {
    crate::clock::epoch_date(epoch).unwrap_or_else(|| epoch.to_string())
}

// ── Fallback directory scan ─────────────────────────────────────────

fn discover_cert_dirs() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let dirs: Vec<PathBuf> = if cfg!(target_os = "linux") {
        vec![
            "/etc/letsencrypt/live".into(),
            "/etc/pki/tls/certs".into(),
        ]
    } else if cfg!(target_os = "macos") {
        vec!["/etc/letsencrypt/live".into()]
    } else if cfg!(target_os = "windows") {
        vec!["C:\\Certbot\\live".into()]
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
