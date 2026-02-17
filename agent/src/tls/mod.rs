use crate::config::AgentConfig;
use crate::grpc::proto::MintCertResponse;

pub fn store_credentials(
    server_id: &str,
    cert: &MintCertResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = AgentConfig::data_dir();
    std::fs::create_dir_all(&data_dir)?;

    let cert_path = data_dir.join("client.crt");
    let key_path = data_dir.join("client.key");
    let ca_path = data_dir.join("ca.crt");

    std::fs::write(&cert_path, &cert.client_cert_pem)?;
    std::fs::write(&key_path, &cert.client_key_pem)?;
    std::fs::write(&ca_path, &cert.ca_chain_pem)?;

    // Set restrictive permissions on key file (Unix only)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    tracing::info!(
        "Stored credentials for server {} at {:?}",
        server_id,
        data_dir
    );

    Ok(())
}

pub fn load_credentials() -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let data_dir = AgentConfig::data_dir();

    let cert = std::fs::read(data_dir.join("client.crt"))?;
    let key = std::fs::read(data_dir.join("client.key"))?;
    let ca = std::fs::read(data_dir.join("ca.crt"))?;

    Ok((cert, key, ca))
}

pub fn needs_renewal(not_after: &prost_types::Timestamp) -> bool {
    let expiry = chrono::DateTime::from_timestamp(not_after.seconds, not_after.nanos as u32)
        .unwrap_or_default();
    let renewal_threshold = chrono::Utc::now() + chrono::Duration::days(7);
    expiry <= renewal_threshold
}
