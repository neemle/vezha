use tonic::transport::Channel;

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
    let channel = build_enrollment_channel(config).await?;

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
        .await?;

    Ok(response.into_inner())
}

pub async fn reconnect_with_otp(
    config: &AgentConfig,
    server_id: &str,
    otp: &str,
) -> Result<ReconnectWithOtpResponse, Box<dyn std::error::Error>> {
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
    let mut endpoint = Channel::from_shared(config.endpoint.clone())?;

    let tls = tonic::transport::ClientTlsConfig::new();
    if !config.tls.custom_ca_path.is_empty() {
        if let Ok(custom_ca) = std::fs::read(&config.tls.custom_ca_path) {
            let tls = tls.ca_certificate(
                tonic::transport::Certificate::from_pem(&custom_ca),
            );
            endpoint = endpoint.tls_config(tls)?;
        }
    } else if config.endpoint.starts_with("https://") {
        endpoint = endpoint.tls_config(tls)?;
    }

    Ok(endpoint.connect().await?)
}
