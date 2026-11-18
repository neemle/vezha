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
        .map_err(|e| {
            log_grpc_status_safely("JoinWithOtp RPC failed", &e);
            e
        })?;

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
        .await?;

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

async fn build_enrollment_channel(
    config: &AgentConfig,
) -> Result<Channel, Box<dyn std::error::Error>> {
    tracing::debug!("Building channel to {}", config.endpoint);
    let mut endpoint = Channel::from_shared(config.endpoint.clone())?;

    // tonic 0.11 trusted the bundled webpki roots whenever its `tls-webpki-roots`
    // feature was on; tonic 0.14 needs them asked for, so the trust set stays the same.
    let tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
    if !config.tls.custom_ca_path.is_empty() {
        tracing::debug!("Using custom CA from {}", config.tls.custom_ca_path);
        if let Ok(custom_ca) = std::fs::read(&config.tls.custom_ca_path) {
            let tls = tls.ca_certificate(
                tonic::transport::Certificate::from_pem(&custom_ca),
            );
            endpoint = endpoint.tls_config(tls)?;
        }
    } else if config.endpoint.starts_with("https://") {
        tracing::debug!("Using default TLS with system/webpki root CAs");
        endpoint = endpoint.tls_config(tls)?;
    } else {
        tracing::debug!("Using plaintext (no TLS)");
    }

    tracing::debug!("Connecting...");
    let channel = endpoint.connect().await.map_err(|e| {
        tracing::error!("Failed to connect to {}: {}", config.endpoint, e);
        e
    })?;
    tracing::debug!("Connected successfully");

    Ok(channel)
}
