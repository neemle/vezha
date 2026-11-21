use std::error::Error;
use tonic::transport::Channel;

/// Headers that are safe to log on a gRPC failure. Anything outside
/// this list is dumped as `<redacted>` because trailers from a
/// misconfigured (or hostile) server can echo OTPs, bootstrap tokens,
/// or auth metadata back to the client. The list is intentionally
/// minimal — gRPC ships its own status/message via the typed Status
/// (already logged separately).
const SAFE_GRPC_TRAILERS: &[&str] = &[
    "grpc-status",
    "grpc-message",
    "content-type",
    "x-request-id",
    "request-id",
];

/// Log a gRPC failure without spilling sensitive trailer values.
/// Replaces the previous "log every header" pattern that could leak
/// echoed OTPs back into local journald.
fn log_grpc_status_safely(prefix: &str, e: &tonic::Status) {
    tracing::error!("{}: code={}, message={}", prefix, e.code(), e.message());
    if let Some(source) = e.source() {
        tracing::error!("  source: {source}");
    }
    for kv in e.metadata().iter() {
        match kv {
            tonic::metadata::KeyAndValueRef::Ascii(k, v) => {
                if SAFE_GRPC_TRAILERS.iter().any(|s| s.eq_ignore_ascii_case(k.as_str())) {
                    tracing::error!("  header: {}={}", k, v.to_str().unwrap_or("?"));
                } else {
                    tracing::error!("  header: {}=<redacted>", k);
                }
            }
            tonic::metadata::KeyAndValueRef::Binary(k, v) => {
                tracing::error!("  header: {}=<binary {} bytes>", k, v.as_encoded_bytes().len());
            }
        }
    }
}

/// The server's reason codes for a refused join (`0x000C0002`) or reconnect (`0x000C0003`) code
/// (`NotFound`, "Invalid or expired OTP"). A wrong, expired, unknown and locked code are answered
/// exactly alike on purpose (a distinct answer would tell a guesser which codes exist), so the
/// agent cannot tell them apart either, and the one thing the user can do is the same for all
/// of them: get a new code (VEZHA-232).
const OTP_REFUSAL_CODES: &[&str] = &["0x000C0002", "0x000C0003"];

/// The user-facing line for a refused enrolment code, or `None` for any other failure. The
/// server's reason code stays in the line (for support). It must not say whether the code was
/// locked, wrong or expired, and it must not promise that a retry will work: no retry loop.
/// ASCII only (the Windows console).
pub(crate) fn otp_refusal_hint(e: &tonic::Status) -> Option<String> {
    if e.code() != tonic::Code::NotFound {
        return None;
    }
    let code = OTP_REFUSAL_CODES
        .iter()
        .find(|c| e.message().contains(&format!("[{c}]")))?;
    Some(format!(
        "Invalid or expired code: ask an Admin for a new one [{code}]"
    ))
}

/// Log an enrolment RPC failure, plus the hint of [`otp_refusal_hint`] when it applies.
fn report_enrollment_failure(prefix: &str, e: &tonic::Status) {
    log_grpc_status_safely(prefix, e);
    if let Some(hint) = otp_refusal_hint(e) {
        tracing::error!("{hint}");
    }
}

use super::proto::{
    enrollment_client::EnrollmentClient,
    JoinWithOtpRequest, JoinWithOtpResponse,
    ReconnectWithOtpRequest, ReconnectWithOtpResponse,
    MintCertRequest, MintCertResponse,
};
use crate::config::AgentConfig;

pub async fn join_with_otp(
    config: &AgentConfig,
    cluster_id: &str,
    otp: &str,
) -> Result<JoinWithOtpResponse, Box<dyn std::error::Error>> {
    tracing::debug!("Connecting to enrollment endpoint: {}", config.endpoint);
    let channel = build_enrollment_channel(config).await?;
    tracing::debug!("Channel established, sending JoinWithOtp RPC");

    let mut client = EnrollmentClient::new(channel);

    let response = client
        .join_with_otp(JoinWithOtpRequest {
            otp: otp.to_string(),
            cluster_id: cluster_id.to_string(),
            hostname: gethostname(),
            os: std::env::consts::OS.to_string(),
            os_version: get_os_version(),
            arch: std::env::consts::ARCH.to_string(),
        })
        .await
        .inspect_err(|e| report_enrollment_failure("JoinWithOtp RPC failed", e))?;

    Ok(response.into_inner())
}

pub async fn reconnect_with_otp(
    config: &AgentConfig,
    server_id: &str,
    otp: &str,
) -> Result<ReconnectWithOtpResponse, Box<dyn std::error::Error>> {
    tracing::debug!("Connecting to enrollment endpoint for reconnect: {}", config.endpoint);
    let channel = build_enrollment_channel(config).await?;

    let mut client = EnrollmentClient::new(channel);

    let response = client
        .reconnect_with_otp(ReconnectWithOtpRequest {
            server_id: server_id.to_string(),
            reconnect_otp: otp.to_string(),
        })
        .await
        .inspect_err(|e| report_enrollment_failure("ReconnectWithOtp RPC failed", e))?;

    Ok(response.into_inner())
}

pub async fn mint_cert(
    config: &AgentConfig,
    bootstrap_token: &str,
) -> Result<MintCertResponse, Box<dyn std::error::Error>> {
    tracing::debug!("Connecting to enrollment endpoint for cert minting");
    let channel = build_enrollment_channel(config).await?;

    let mut client = EnrollmentClient::new(channel);

    let response = client
        .mint_cert(MintCertRequest {
            bootstrap_token: bootstrap_token.to_string(),
        })
        .await?;

    Ok(response.into_inner())
}

fn gethostname() -> String {
    hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn get_os_version() -> String {
    sysinfo::System::long_os_version().unwrap_or_else(|| "unknown".to_string())
}

/// The operator's extra trust anchor (`tls.custom_ca_path`), or `None` when none is configured
/// or the file cannot be read. An unreadable file is logged and treated as "not configured":
/// tonic 0.11 then fell back to the bundled public roots for an `https://` endpoint, while
/// tonic 0.14 refuses an `https://` endpoint that has no TLS config at all, so ignoring the
/// failure here would cut the agent off after the upgrade (and an agent that cannot connect
/// cannot be repaired remotely).
pub(crate) fn read_custom_ca(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    match std::fs::read(path) {
        Ok(pem) => {
            tracing::debug!("Using custom CA from {}", path);
            Some(pem)
        }
        Err(e) => {
            tracing::warn!(
                "Custom CA {} cannot be read ({}); using the bundled public roots only",
                path,
                e
            );
            None
        }
    }
}

/// TLS config of the enrollment channel: the bundled webpki roots (tonic 0.11 added them
/// implicitly through its `tls-webpki-roots` feature, tonic 0.14 needs them asked for) plus
/// the custom CA when there is one. Plain `http://` without a custom CA stays plaintext.
fn enrollment_tls(
    endpoint: &str,
    custom_ca: Option<Vec<u8>>,
) -> Option<tonic::transport::ClientTlsConfig> {
    let tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
    match custom_ca {
        Some(pem) => Some(tls.ca_certificate(tonic::transport::Certificate::from_pem(pem))),
        None if endpoint.starts_with("https://") => {
            tracing::debug!("Using default TLS with the bundled webpki root CAs");
            Some(tls)
        }
        None => None,
    }
}

async fn build_enrollment_channel(
    config: &AgentConfig,
) -> Result<Channel, Box<dyn std::error::Error>> {
    tracing::debug!("Building channel to {}", config.endpoint);
    let mut endpoint = Channel::from_shared(config.endpoint.clone())?;

    let custom_ca = read_custom_ca(&config.tls.custom_ca_path);
    match enrollment_tls(&config.endpoint, custom_ca) {
        Some(tls) => endpoint = endpoint.tls_config(tls)?,
        None => tracing::debug!("Using plaintext (no TLS)"),
    }

    tracing::debug!("Connecting...");
    let channel = endpoint.connect().await.map_err(|e| {
        tracing::error!("Failed to connect to {}: {}", config.endpoint, e);
        e
    })?;
    tracing::debug!("Connected successfully");

    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(e: &(dyn std::error::Error + 'static)) -> String {
        let mut out = e.to_string();
        let mut cur = e.source();
        while let Some(s) = cur {
            out.push_str(" <- ");
            out.push_str(&s.to_string());
            cur = s.source();
        }
        out
    }

    /// Runs `f` under a subscriber that writes the log lines into a buffer and returns them.
    fn captured_log(f: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf(Arc::new(Mutex::new(Vec::new())));
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    const HINT: &str = "Invalid or expired code: ask an Admin for a new one";

    /// VEZHA-232: the old output was only `JoinWithOtp RPC failed ... [0x000C0002] Invalid or
    /// expired OTP`; it now carries the hint too, and the original line (with the server's code)
    /// is still there.
    #[test]
    fn join_refusal_log_has_hint_and_keeps_the_original_line() {
        let log = captured_log(|| {
            report_enrollment_failure(
                "JoinWithOtp RPC failed",
                &tonic::Status::not_found("[0x000C0002] Invalid or expired OTP"),
            )
        });
        assert!(log.contains("JoinWithOtp RPC failed: code="), "{log}");
        assert!(
            log.contains("message=[0x000C0002] Invalid or expired OTP"),
            "{log}"
        );
        assert!(log.contains(&format!("{HINT} [0x000C0002]")), "{log}");
    }

    #[test]
    fn reconnect_refusal_log_has_hint_with_its_own_code() {
        let log = captured_log(|| {
            report_enrollment_failure(
                "ReconnectWithOtp RPC failed",
                &tonic::Status::not_found("[0x000C0003] Invalid or expired OTP"),
            )
        });
        assert!(
            log.contains("message=[0x000C0003] Invalid or expired OTP"),
            "{log}"
        );
        assert!(log.contains(&format!("{HINT} [0x000C0003]")), "{log}");
        assert!(!log.contains("0x000C0002"), "{log}");
    }

    #[test]
    fn hint_mapping_only_for_the_otp_refusal() {
        let join = otp_refusal_hint(&tonic::Status::not_found(
            "[0x000C0002] Invalid or expired OTP",
        ));
        assert_eq!(
            join.as_deref(),
            Some("Invalid or expired code: ask an Admin for a new one [0x000C0002]")
        );
        let reconnect = otp_refusal_hint(&tonic::Status::not_found(
            "[0x000C0003] Invalid or expired OTP",
        ));
        assert_eq!(
            reconnect.as_deref(),
            Some("Invalid or expired code: ask an Admin for a new one [0x000C0003]")
        );
        // other failures get no hint (and no retry advice): the server being down, a bad
        // request, another reason code, the same code under another gRPC status
        for s in [
            tonic::Status::unavailable("[0x000C0001] database unavailable"),
            tonic::Status::invalid_argument("[0x000C000C] malformed id"),
            tonic::Status::unauthenticated("[0x000C0004] Invalid bootstrap token"),
            tonic::Status::not_found("[0x000C000B] server not found"),
            tonic::Status::internal("[0x000C0002] Invalid or expired OTP"),
            tonic::Status::not_found("Invalid or expired OTP"),
        ] {
            assert_eq!(otp_refusal_hint(&s), None, "{s:?}");
            let log = captured_log(|| report_enrollment_failure("X failed", &s));
            assert!(!log.contains("ask an Admin"), "{log}");
        }
    }

    /// The hint is the same for every refusal (no oracle: it must not name a lock, a wrong
    /// code or an expiry), is ASCII, and does not promise that the lock goes away or stays.
    #[test]
    fn hint_is_uniform_ascii_and_says_nothing_about_the_lock() {
        let hint = otp_refusal_hint(&tonic::Status::not_found(
            "[0x000C0002] Invalid or expired OTP",
        ))
        .unwrap()
        .to_lowercase();
        assert!(hint.is_ascii());
        let banned = [
            "lock",
            "wrong",
            "attempt",
            "retry",
            "try again",
            "wait",
            "minute",
        ];
        for word in banned {
            assert!(!hint.contains(word), "{hint}");
        }
    }

    #[test]
    fn custom_ca_unset_missing_and_present() {
        assert!(read_custom_ca("").is_none());
        assert!(read_custom_ca("/nonexistent/vezha-test/ca.pem").is_none());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, b"pem bytes").unwrap();
        assert_eq!(
            read_custom_ca(path.to_str().unwrap()).as_deref(),
            Some(&b"pem bytes"[..])
        );
    }

    #[test]
    fn enrollment_tls_decision_matrix() {
        let ca = || Some(b"pem".to_vec());
        // https always gets TLS: with the custom CA, or the bundled roots when it is missing.
        assert!(enrollment_tls("https://vezha.example:443", ca()).is_some());
        assert!(enrollment_tls("https://vezha.example:443", None).is_some());
        // a custom CA is applied to http:// too (tonic ignores TLS for a plain http URI);
        // http:// without one stays plaintext.
        assert!(enrollment_tls("http://10.0.0.1:50051", ca()).is_some());
        assert!(enrollment_tls("http://10.0.0.1:50051", None).is_none());
    }

    /// Regression for the tonic 0.14 upgrade: with `custom_ca_path` set but unreadable, an
    /// `https://` endpoint used to get the default TLS (bundled roots) and must still do so. The
    /// bug was "Connecting to HTTPS without TLS enabled", raised before any handshake.
    #[tokio::test]
    async fn https_with_unreadable_custom_ca_still_attempts_tls() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // accept and hang up: the TLS handshake can only fail, "no TLS" is never the reason
        std::thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                drop(sock);
            }
        });
        let mut config = AgentConfig::new_for_join(&format!("https://127.0.0.1:{port}"));
        config.tls.custom_ca_path = "/nonexistent/vezha-test/ca.pem".to_string();
        let err = build_enrollment_channel(&config)
            .await
            .expect_err("handshake must fail");
        let msg = chain(err.as_ref());
        assert!(
            !msg.contains("without TLS"),
            "https endpoint was attempted without TLS: {msg}"
        );
    }
}
