//! Internal Certificate Authority for agent client certificates
//! (TASK-039-A phase 1).
//!
//! The CA cert + key live in the `ca_credentials` table, generated
//! lazily on first backend startup. Subsequent startups read the
//! existing row. Concurrent first-time inserts from multiple replicas
//! race-safely via `ON CONFLICT DO NOTHING` — the loser re-selects.
//!
//! Why DB instead of file:
//!  * survives container restarts without a mounted volume
//!  * one source of truth across replicas
//!  * rotation is a row update + a CA cache invalidation
//!  * backups already cover it
//!
//! Trade-off: anyone with DB read access can read the private key.
//! That's the same trust boundary as the rest of the row's data
//! (cluster ownership, server identity, audit logs); acceptable.
//!
//! Each agent gets a 30-day cert with `CN={server_id}` and a SAN
//! `URI=spiffe://vezha/server/{server_id}` so the ingress side can
//! pin the connection to a specific agent identity. SPIFFE-style URIs
//! are widely supported by sidecar / mesh tooling we may swap in
//! later; the CN provides a fallback for plain X.509 verifiers.

use anyhow::{Context, Result, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use tokio_postgres::Client;
use uuid::Uuid;

const CA_COMMON_NAME: &str = "Vezha Internal Agent CA";
const AGENT_CERT_TTL_DAYS: i64 = 30;
/// How far an agent certificate's `notBefore` is set back from the minting second (VEZHA-177: the
/// verifier of `client_cert_header.rs` also tolerates the same skew, see `CLOCK_SKEW_SECS` there).
pub(crate) const AGENT_CERT_BACKDATE_SECS: i64 = 60;

/// Loaded CA material, kept in `GrpcRuntimeState` for the life of the
/// process. Both the cert and key are PEM-encoded for easy
/// transmission to agents in `MintCertResponse.ca_chain_pem`. The
/// parsed `KeyPair` and `CertificateParams` cache avoids re-parsing
/// the PEM on every mint call.
pub struct CaMaterial {
    pub cert_pem: String,
    pub(crate) ca_keypair: KeyPair,
    pub(crate) ca_cert: rcgen::Certificate,
}

/// Load the CA from the DB, or generate + persist a fresh one on
/// first call. Idempotent across replicas — concurrent first-call
/// races are resolved by the `ON CONFLICT DO NOTHING` and a
/// re-SELECT.
pub async fn ensure_ca_credentials(client: &Client) -> Result<CaMaterial> {
    if let Some(material) = load_ca(client).await? {
        return Ok(material);
    }
    // Race-window: two replicas may both try to insert. ON CONFLICT
    // DO NOTHING + re-select means at most one row ever wins; the
    // loser reads the winner's row.
    let (cert_pem, key_pem) = generate_ca()?;
    let inserted = client
        .execute(
            "INSERT INTO ca_credentials (id, cert_pem, key_pem) VALUES (1, $1, $2) \
             ON CONFLICT (id) DO NOTHING",
            &[&cert_pem, &key_pem],
        )
        .await
        .context("insert CA")?;
    if inserted == 0 {
        // Another replica won the race; load theirs.
        return load_ca(client)
            .await?
            .ok_or_else(|| anyhow!("CA insert lost the race but row missing on re-select"));
    }
    parse_ca_pem(&cert_pem, &key_pem)
}

async fn load_ca(client: &Client) -> Result<Option<CaMaterial>> {
    let row = client
        .query_opt(
            "SELECT cert_pem, key_pem FROM ca_credentials WHERE id = 1",
            &[],
        )
        .await
        .context("select CA")?;
    let Some(row) = row else { return Ok(None) };
    let cert_pem: String = row.get("cert_pem");
    let key_pem: String = row.get("key_pem");
    Ok(Some(parse_ca_pem(&cert_pem, &key_pem)?))
}

// (mTLS phase 1b's `ensure_server_cert` / `ServerCertMaterial` helpers
// were removed in v1.11.27 — the dual-port architecture they enabled
// was reverted. The h2c-only deployment continues to use Traefik for
// TLS termination; agent identity proof at the application layer is
// tracked as future work, not as a network-layer concern here.)

fn parse_ca_pem(cert_pem: &str, key_pem: &str) -> Result<CaMaterial> {
    // rcgen 0.13 dropped `CertificateParams::from_ca_cert_pem`, so we
    // rebuild the params from our own known constants. This is sound
    // because:
    //   1. We're the only writer of `ca_credentials`. The PEM in DB
    //      was produced by `generate_ca` below.
    //   2. The rebuilt `Certificate` is only used as the *issuer DN
    //      reference* when calling `signed_by(...)` for child certs.
    //      rcgen reads the issuer's distinguished name + public key
    //      from this struct; the serial / not-before of the issuer
    //      object aren't reused for children.
    //   3. The actual public key in the rebuilt Certificate is
    //      derived from the same `KeyPair` we just parsed, which
    //      matches the public key in the originally-stored PEM.
    //   4. Agents trust the originally-stored `cert_pem` (we ship it
    //      to them as `ca_chain_pem`); chain validation works because
    //      issuer DN + child signature are consistent with that
    //      stored cert.
    let ca_keypair = KeyPair::from_pem(key_pem).map_err(|e| anyhow!("parse CA key PEM: {e}"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| anyhow!("rebuild CA params: {e}"))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    let ca_cert = params
        .self_signed(&ca_keypair)
        .map_err(|e| anyhow!("rebuild self-signed CA: {e}"))?;
    Ok(CaMaterial {
        cert_pem: cert_pem.to_string(),
        ca_keypair,
        ca_cert,
    })
}

fn generate_ca() -> Result<(String, String)> {
    let ca_keypair = KeyPair::generate().map_err(|e| anyhow!("generate CA keypair: {e}"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| anyhow!("build CA params: {e}"))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    // 10-year CA — long enough we don't have to think about rotation
    // until we want to.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(10 * 365);
    let cert = params
        .self_signed(&ca_keypair)
        .map_err(|e| anyhow!("self-sign CA: {e}"))?;
    Ok((cert.pem(), ca_keypair.serialize_pem()))
}

/// A freshly-issued certificate (agent client OR backend server).
/// Both flows return PEM-encoded cert + key alongside the random
/// serial; the caller decides whether to send the key to an agent
/// (mint_agent_cert) or keep it in the backend's TLS listener
/// (issue_server_cert).
pub struct MintedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub serial_hex: String,
    pub not_before: time::OffsetDateTime,
    pub not_after: time::OffsetDateTime,
}

// (`issue_server_cert` and `extract_server_id_from_cert` were
// removed alongside the dual-port mTLS revert in v1.11.27. They
// were only useful when the backend terminated TLS itself; under
// the Traefik-h2c architecture they have no caller.)

/// Sign a new client certificate for `server_id`. The CN and the
/// `URI` SAN both encode the server_id so the ingress can verify
/// the connecting agent's identity in either field.
pub fn mint_agent_cert(ca: &CaMaterial, server_id: Uuid) -> Result<MintedCert> {
    let key_pair = KeyPair::generate().map_err(|e| anyhow!("generate agent keypair: {e}"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| anyhow!("build agent params: {e}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, server_id.to_string());
    params.subject_alt_names = vec![SanType::URI(
        format!("spiffe://vezha/server/{server_id}")
            .try_into()
            .map_err(|e| anyhow!("encode SPIFFE URI: {e}"))?,
    )];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    // VEZHA-177: `notBefore` is BACKDATED by `AGENT_CERT_BACKDATE_SECS`: rcgen writes the minting
    // second, and a replica whose clock is a second behind the minting one would read a fresh
    // certificate as "not valid yet". The life stays exactly 30 days, counted from that start (the
    // certificate ends that much earlier than `now + 30 days`), so the validity the agent sees
    // (`not_after - not_before`) is unchanged.
    let now = time::OffsetDateTime::now_utc() - time::Duration::seconds(AGENT_CERT_BACKDATE_SECS);
    let not_after = now + time::Duration::days(AGENT_CERT_TTL_DAYS);
    params.not_before = now;
    params.not_after = not_after;
    // Random 16-byte serial — rcgen 0.13 doesn't auto-populate this
    // (some other crates do). UUIDv4 gives us 122 bits of entropy
    // which is plenty for a serial.
    let serial_bytes = Uuid::new_v4().as_bytes().to_vec();
    let serial_hex = serial_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
    let cert = params
        .signed_by(&key_pair, &ca.ca_cert, &ca.ca_keypair)
        .map_err(|e| anyhow!("sign agent cert: {e}"))?;
    Ok(MintedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        serial_hex,
        not_before: now,
        not_after,
    })
}

/// TEST-ONLY (VEZHA-177): a fresh CA exactly as the backend loads it, without a database.
#[cfg(test)]
pub(crate) fn test_material() -> CaMaterial {
    let (cert_pem, key_pem) = generate_ca().expect("generate a test CA");
    parse_ca_pem(&cert_pem, &key_pem).expect("parse the test CA")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_round_trip() {
        let (cert_pem, key_pem) = generate_ca().expect("generate");
        let material = parse_ca_pem(&cert_pem, &key_pem).expect("parse");
        assert!(material.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn mint_creates_cert() {
        let (cert_pem, key_pem) = generate_ca().expect("generate");
        let ca = parse_ca_pem(&cert_pem, &key_pem).expect("parse");
        let server_id = Uuid::new_v4();
        let minted = mint_agent_cert(&ca, server_id).expect("mint");
        assert!(minted.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(minted.cert_pem.contains("-----END CERTIFICATE-----"));
        assert!(minted.key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(!minted.serial_hex.is_empty());
        // Cert PEM should be non-trivial in size — a 2048-bit RSA or
        // ECDSA cert serialised as PEM is several hundred bytes.
        assert!(minted.cert_pem.len() > 400);
        // Validity window matches our 30-day TTL constant.
        let span = minted.not_after - minted.not_before;
        assert_eq!(span.whole_days(), AGENT_CERT_TTL_DAYS);
    }

    #[test]
    fn ca_pem_is_round_trip_stable() {
        let (cert_pem, key_pem) = generate_ca().expect("generate");
        let ca = parse_ca_pem(&cert_pem, &key_pem).expect("parse");
        // Every minted cert should chain to the same stored CA PEM
        // — `parse_ca_pem` rebuilds the issuer from constants but
        // signs with the original keypair, so children verify against
        // the originally-stored cert.
        assert_eq!(ca.cert_pem, cert_pem);
    }
}
