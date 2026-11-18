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
    // Lock down the data dir itself — TASK-040-F. Default umask leaves
    // /var/lib/vezha world-traversable; cert files inside are private,
    // but the directory listing leaks server-id (file naming) and the
    // existence of vezha at all. 0700 keeps everything tenant-private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
    }

    std::fs::write(data_dir.join("client.crt"), &cert.client_cert_pem)?;
    std::fs::write(data_dir.join("client.key"), &cert.client_key_pem)?;
    std::fs::write(data_dir.join("ca.crt"), &cert.ca_chain_pem)?;

    // TASK-039-A residual — persist the per-agent HMAC secret if the
    // backend issued one. Older backends (pre-v1.11.28) leave this
    // empty; the agent simply won't sign Hello messages and the
    // backend's admission will fall through to the legacy path.
    if !cert.identity_secret_hex.is_empty() {
        std::fs::write(data_dir.join("identity.secret"), &cert.identity_secret_hex)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The private key is the only true secret here, but we also
        // chmod 0600 the cert + CA so that `ls /var/lib/vezha/` from
        // a local non-root user reveals nothing useful even on a
        // misconfigured host where the parent dir's 0700 didn't
        // stick (containers, custom installs).
        for name in ["client.key", "client.crt", "ca.crt", "identity.secret"] {
            let p = data_dir.join(name);
            // identity.secret may not exist on older backends.
            if p.exists() {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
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

/// Load the per-agent HMAC secret persisted at `mint_cert` time
/// (TASK-039-A residual). Returns `None` if no secret was ever
/// stored — the agent operates in legacy mode against backends
/// that don't yet require identity proof.
///
/// The file holds the hex-encoded 32-byte secret, the same string
/// returned by the backend in `MintCertResponse.identity_secret_hex`.
pub fn load_identity_secret() -> Option<Vec<u8>> {
    let path = AgentConfig::data_dir().join("identity.secret");
    let hex_str = std::fs::read_to_string(&path).ok()?;
    let hex_str = hex_str.trim();
    if hex_str.is_empty() {
        return None;
    }
    decode_hex(hex_str)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.as_chunks::<2>().0 {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn needs_renewal(not_after: &prost_types::Timestamp) -> bool {
    let expiry = chrono::DateTime::from_timestamp(not_after.seconds, not_after.nanos as u32)
        .unwrap_or_default();
    let renewal_threshold = chrono::Utc::now() + chrono::Duration::days(7);
    expiry <= renewal_threshold
}
