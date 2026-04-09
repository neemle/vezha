use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::grpc::proto::MetricPoint;

/// Cached SSL scan results with timestamp.
struct SslCache {
    metrics: Vec<MetricPoint>,
    scanned_at: Instant,
}

static CACHE: Mutex<Option<SslCache>> = Mutex::new(None);

/// Rescan interval: certificates don't change every second.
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    for path in discover_cert_files() {
        if let Ok(data) = std::fs::read(&path) {
            let certs = parse_certificates(&data);
            for info in certs {
                let days = (info.not_after - now) as f64 / 86400.0;
                metrics.push(MetricPoint {
                    metric_key: "ssl.days_until_expiry".to_string(),
                    labels: build_labels(&path, &info),
                    value: days,
                });
            }
        }
    }
    metrics
}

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
    // Include human-readable dates for UI display
    labels.insert("not_before".into(), format_epoch(info.not_before));
    labels.insert("not_after".into(), format_epoch(info.not_after));
    labels
}

fn parse_certificates(data: &[u8]) -> Vec<CertInfo> {
    let mut results = Vec::new();
    // Try PEM first, then DER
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
    // Skip CA certificates (we care about leaf/server certs)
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

fn extract_cn(
    name: &x509_parser::x509::X509Name,
) -> Option<String> {
    name.iter_common_name()
        .next()
        .and_then(|cn| {
            cn.as_str().ok().map(String::from)
        })
}

fn extract_first_san(
    cert: &x509_parser::certificate::X509Certificate,
) -> Option<String> {
    use x509_parser::extensions::ParsedExtension;
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    x509_parser::extensions::GeneralName::DNSName(dns) => {
                        return Some(dns.to_string());
                    }
                    _ => continue,
                }
            }
        }
    }
    None
}

fn format_serial(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":")
}

fn discover_cert_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let scan_dirs = cert_scan_directories();

    for dir in &scan_dirs {
        if !dir.is_dir() {
            continue;
        }
        scan_directory(dir, &mut files);
    }
    files
}

fn cert_scan_directories() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if cfg!(target_os = "linux") {
        add_linux_cert_dirs(&mut dirs);
    } else if cfg!(target_os = "macos") {
        add_macos_cert_dirs(&mut dirs);
    } else if cfg!(target_os = "windows") {
        add_windows_cert_dirs(&mut dirs);
    }
    dirs
}

fn add_linux_cert_dirs(dirs: &mut Vec<PathBuf>) {
    dirs.push("/etc/letsencrypt/live".into());
    dirs.push("/etc/nginx/ssl".into());
    dirs.push("/etc/apache2/ssl".into());
    dirs.push("/etc/httpd/ssl".into());
    dirs.push("/etc/pki/tls/certs".into());
    dirs.push("/opt/ssl".into());
    dirs.push("/srv/ssl".into());
}

fn add_macos_cert_dirs(dirs: &mut Vec<PathBuf>) {
    dirs.push("/etc/letsencrypt/live".into());
    dirs.push("/usr/local/etc/nginx/ssl".into());
    dirs.push("/opt/homebrew/etc/nginx/ssl".into());
    dirs.push("/opt/ssl".into());
}

fn add_windows_cert_dirs(dirs: &mut Vec<PathBuf>) {
    dirs.push("C:\\Certbot\\live".into());
    dirs.push("C:\\nginx\\ssl".into());
    dirs.push("C:\\ssl".into());
}

/// Walk directories up to 3 levels deep, collecting cert-like files.
fn scan_directory(dir: &Path, files: &mut Vec<PathBuf>) {
    let walker = walkdir::WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok());

    for entry in walker {
        if entry.file_type().is_file() && is_cert_extension(entry.path()) {
            files.push(entry.into_path());
        }
    }
}

fn is_cert_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("pem" | "crt" | "cer" | "cert")
    )
}

fn format_epoch(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| epoch.to_string())
}
