use crate::config::AgentConfig;
use crate::grpc::proto::MintCertResponse;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct CertMeta {
    pub not_after_seconds: i64,
    pub not_after_nanos: i32,
    pub serial: String,
}

pub fn store_credentials(
    server_id: &str,
    cert: &MintCertResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = AgentConfig::data_dir();
    std::fs::create_dir_all(&data_dir)?;

    std::fs::write(data_dir.join("client.crt"), &cert.client_cert_pem)?;
    std::fs::write(data_dir.join("client.key"), &cert.client_key_pem)?;
    std::fs::write(data_dir.join("ca.crt"), &cert.ca_chain_pem)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_path = data_dir.join("client.key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    store_cert_meta(cert)?;

    tracing::info!(
        "Stored credentials for server {} at {:?}",
        server_id,
        data_dir
    );

    Ok(())
}

fn store_cert_meta(cert: &MintCertResponse) -> Result<(), Box<dyn std::error::Error>> {
    let na = cert.not_after.as_ref().ok_or("missing not_after")?;
    let meta = CertMeta {
        not_after_seconds: na.seconds,
        not_after_nanos: na.nanos,
        serial: cert.serial.clone(),
    };
    let path = AgentConfig::data_dir().join("cert_meta.json");
    std::fs::write(&path, serde_json::to_string(&meta)?)?;
    Ok(())
}

pub fn load_cert_meta() -> Result<CertMeta, Box<dyn std::error::Error>> {
    let path = AgentConfig::data_dir().join("cert_meta.json");
    let content = std::fs::read_to_string(&path)?;
    let meta: CertMeta = serde_json::from_str(&content)?;
    Ok(meta)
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
