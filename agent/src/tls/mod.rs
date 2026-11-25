use std::io::Write as _;
use std::path::Path;

use crate::config::AgentConfig;
use crate::grpc::proto::MintCertResponse;

/// The file of the CURRENT identity secret (hex).
const IDENTITY_SECRET_FILE: &str = "identity.secret";
/// The file of a PENDING identity secret (hex): a renewal issued it and the server has not yet
/// been told that it arrived (VEZHA-181). The current secret stays in [`IDENTITY_SECRET_FILE`]
/// until the server acknowledges, then the pending one replaces it ([`promote_pending_in`]).
const IDENTITY_PENDING_FILE: &str = "identity.pending";

#[derive(serde::Serialize, serde::Deserialize)]
pub struct CertMeta {
    pub not_after_seconds: i64,
    pub not_after_nanos: i32,
    pub serial: String,
}

/// The temporary file [`write_atomic`] writes beside `path`: `<file name>.tmp`. A caller that
/// gives up on a failed write removes it with this name (the writer leaves it, private, so that a
/// failure is inspectable).
pub(crate) fn temp_sibling(path: &Path) -> std::path::PathBuf {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    path.with_file_name(tmp_name)
}

/// Writes `bytes` to `path` so that a crash leaves either the old file or the new one, never a
/// torn one: a private temporary file beside it (mode 0600 on Unix from the start, so the
/// content is never readable by others), flushed to disk, then renamed over `path` (VEZHA-181).
/// A temporary file a crash left behind is overwritten by the next write and read by nobody.
///
/// This is the ONE writer of every private file of the agent (VEZHA-23 fix batch, items H and
/// F10): the credential files, `agent.toml`, the integrity store (watch configs and snapshots) and
/// the temporary reports of the integrity diff and the web forensic scan. Windows: the file gets
/// the ACL it inherits from its directory; the writer sets none (an owner item, see TESTING.md
/// `## VEZHA-23 fix batch (agent)`).
///
/// The temporary file is created EXCLUSIVELY (VEZHA-23 QA-fix batch 2, F4): whatever sits at
/// `<target>.tmp` (a crash's leftover, or a symbolic or hard link somebody planted) is unlinked
/// first (`unlink` removes the name, never what a link points to), and the file is then opened
/// with `O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600. If something is created at that name between
/// the unlink and the open, the open fails and so does the write: it is never followed. A write
/// that fails after the file was created leaves it (0600), as before.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = temp_sibling(path);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        // `create_new` is O_CREAT | O_EXCL: it fails on ANY existing entry, a dangling symlink
        // included
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    // (a failed write leaves its private temporary file, as before: the next write unlinks it, a
    // caller that gives up removes it, and the tests that interrupt the write inspect it)
    written?;
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        // the rename itself reaches the disk (best effort: a directory cannot be synced everywhere)
        if let Some(dir) = path.parent() {
            if let Ok(dir) = std::fs::File::open(dir) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

pub fn store_credentials(
    server_id: &str,
    cert: &MintCertResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    store_credentials_in(&AgentConfig::data_dir(), server_id, cert)
}

/// [`store_credentials`] into `data_dir` (the directory is a parameter so that the tests do not
/// touch the machine's).
///
/// Every file is written atomically. The order matters for a crash: the identity secret first (a
/// PENDING one goes to `identity.pending`: the current secret is untouched until the server
/// acknowledges), then the certificate, the key and the CA, then the metadata that says when the
/// certificate expires: a crash anywhere leaves a renewal that is simply made again (the server
/// answers a retry with the same pending secret).
///
/// The certificate and the key are two files, each replaced atomically but NOT together: a crash
/// between `client.crt` and `client.key` leaves a mismatched pair (a new certificate with the old
/// key) on disk until the retried renewal, which the next connection attempt makes because
/// `cert_meta.json`, written last, still shows the old, near expiry. Until then the agent cannot
/// build its TLS identity from that pair. (Relevant for mTLS enforcement, VEZHA-177.)
pub fn store_credentials_in(
    data_dir: &Path,
    server_id: &str,
    cert: &MintCertResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    // Lock down the data dir itself — TASK-040-F. Default umask leaves
    // /var/lib/vezha world-traversable; cert files inside are private,
    // but the directory listing leaks server-id (file naming) and the
    // existence of vezha at all. 0700 keeps everything tenant-private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    }

    // TASK-039-A residual — persist the per-agent HMAC secret if the
    // backend issued one. Older backends (pre-v1.11.28) leave this
    // empty; the agent simply won't sign Hello messages and the
    // backend's admission will fall through to the legacy path.
    if !cert.identity_secret_hex.is_empty() {
        if cert.identity_secret_pending {
            // VEZHA-181: a renewal's secret is pending until the server acknowledges it. Its
            // expiry (the server's, `identity_pending_expires_at`; 24 h from now when the answer
            // carries none) is stored in the SAME file, so that one atomic write holds the secret
            // and the time after which it may be forgotten (VEZHA-178 TL F1).
            let expires_at = cert
                .identity_pending_expires_at
                .as_ref()
                .map(|t| t.seconds)
                .filter(|seconds| *seconds > 0)
                .unwrap_or_else(|| crate::clock::unix_now() + PENDING_DEFAULT_TTL_SECS);
            write_atomic(
                &data_dir.join(IDENTITY_PENDING_FILE),
                pending_file_content(&cert.identity_secret_hex, expires_at).as_bytes(),
            )?;
        } else {
            // an enrolment: the secret is current at once, and a pending one of an earlier
            // enrolment is void (the server cleared it when it issued this one)
            write_atomic(
                &data_dir.join(IDENTITY_SECRET_FILE),
                cert.identity_secret_hex.as_bytes(),
            )?;
            let _ = std::fs::remove_file(data_dir.join(IDENTITY_PENDING_FILE));
        }
    }

    // The private key is the only true secret here, but we also keep the cert + CA at 0600
    // (write_atomic) so that `ls /var/lib/vezha/` from a local non-root user reveals nothing
    // useful even on a misconfigured host where the parent dir's 0700 didn't stick (containers,
    // custom installs).
    write_atomic(&data_dir.join("client.crt"), &cert.client_cert_pem)?;
    write_atomic(&data_dir.join("client.key"), &cert.client_key_pem)?;
    write_atomic(&data_dir.join("ca.crt"), &cert.ca_chain_pem)?;

    store_cert_meta(data_dir, cert)?;

    tracing::info!(
        "Stored credentials for server {} at {:?}",
        server_id,
        data_dir
    );

    Ok(())
}

fn store_cert_meta(
    data_dir: &Path,
    cert: &MintCertResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let na = cert.not_after.as_ref().ok_or("missing not_after")?;
    let meta = CertMeta {
        not_after_seconds: na.seconds,
        not_after_nanos: na.nanos,
        serial: cert.serial.clone(),
    };
    write_atomic(
        &data_dir.join("cert_meta.json"),
        serde_json::to_string(&meta)?.as_bytes(),
    )?;
    Ok(())
}

pub fn load_cert_meta_from(data_dir: &Path) -> Result<CertMeta, Box<dyn std::error::Error>> {
    let path = data_dir.join("cert_meta.json");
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

/// The CURRENT identity secret in `data_dir` (the one every Hello is signed with): the per-agent
/// HMAC secret persisted at `mint_cert` time (TASK-039-A residual). `None` if no secret was ever
/// stored: the agent operates in legacy mode against backends that don't yet require identity
/// proof. The file holds the hex-encoded 32-byte secret, the same string returned by the backend
/// in `MintCertResponse.identity_secret_hex`.
pub fn load_identity_secret_from(data_dir: &Path) -> Option<Vec<u8>> {
    read_secret_file(&data_dir.join(IDENTITY_SECRET_FILE))
}

/// The PENDING identity secret in `data_dir`, if a renewal issued one that the server has not
/// acknowledged yet (VEZHA-181). (The tests read it; the agent reads [`load_pending_identity_from`].)
#[cfg(test)]
pub fn load_pending_identity_secret_from(data_dir: &Path) -> Option<Vec<u8>> {
    load_pending_identity_from(data_dir).map(|pending| pending.secret)
}

/// How long a pending secret lives when the server's answer did not say (the backend's own
/// lifetime of an unacknowledged secret).
const PENDING_DEFAULT_TTL_SECS: i64 = 24 * 60 * 60;

/// How long after the server's expiry a pending secret counts as forgettable
/// ([`PendingIdentity::forgettable_at`]): the agent's clock may be behind the server's. Being
/// forgettable deletes nothing by itself: the file goes only when a Hello with the current secret
/// is admitted (VEZHA-178 TL re-review), and until then it may still sign one fallback Hello.
pub const PENDING_FORGET_GRACE_SECS: i64 = 10 * 60;

/// The content of `identity.pending`: the hex secret, a newline, the expiry in Unix seconds.
fn pending_file_content(secret_hex: &str, expires_at: i64) -> String {
    format!("{secret_hex}\n{expires_at}\n")
}

/// A pending identity secret and the time (Unix seconds, the SERVER's clock as it told it) at
/// which the server stops accepting it (VEZHA-178 TL F1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIdentity {
    pub secret: Vec<u8>,
    pub expires_at: i64,
}

impl PendingIdentity {
    /// Whether this secret is of no use any more at `now_unix`: the server's expiry has passed
    /// (and the grace for the clocks). It is deleted only when a Hello with the CURRENT secret is
    /// admitted as well (`renewal::note_admitted_with_current`), so that an agent whose clock is
    /// wrong can still offer it once; never because the server refused a call: the refusal of a
    /// throttle, a clock skew or a replay looks the same as an unknown secret.
    pub fn forgettable_at(&self, now_unix: i64) -> bool {
        now_unix > self.expires_at.saturating_add(PENDING_FORGET_GRACE_SECS)
    }
}

/// The pending identity of `data_dir` with its expiry. A file with no expiry (the first format of
/// this file, never deployed) is given its modification time plus the default lifetime.
pub fn load_pending_identity_from(data_dir: &Path) -> Option<PendingIdentity> {
    let path = data_dir.join(IDENTITY_PENDING_FILE);
    let text = std::fs::read_to_string(&path).ok()?;
    let mut lines = text.lines();
    let secret = decode_hex(lines.next()?.trim()).filter(|s| !s.is_empty())?;
    let expires_at = lines
        .next()
        .and_then(|line| line.trim().parse::<i64>().ok())
        .or_else(|| {
            let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
            let seconds = modified
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs();
            Some(i64::try_from(seconds).ok()? + PENDING_DEFAULT_TTL_SECS)
        })?;
    Some(PendingIdentity { secret, expires_at })
}

fn read_secret_file(path: &Path) -> Option<Vec<u8>> {
    let hex_str = std::fs::read_to_string(path).ok()?;
    let hex_str = hex_str.trim();
    if hex_str.is_empty() {
        return None;
    }
    decode_hex(hex_str)
}

/// The server acknowledged the pending secret: it becomes the current one. The pending file is
/// removed AFTER the current file was replaced (each atomically), so a crash between the two
/// leaves both files holding the same secret, and the next acknowledgement (answered
/// idempotently) finishes the cleanup.
pub fn promote_pending_in(data_dir: &Path) -> std::io::Result<bool> {
    let pending_path = data_dir.join(IDENTITY_PENDING_FILE);
    let Ok(text) = std::fs::read_to_string(&pending_path) else {
        return Ok(false);
    };
    // the first line is the secret (the expiry, if any, follows and is dropped with the file)
    let hex_str = text.lines().next().unwrap_or_default().trim();
    write_atomic(&data_dir.join(IDENTITY_SECRET_FILE), hex_str.as_bytes())?;
    std::fs::remove_file(&pending_path)?;
    Ok(true)
}

/// Forgets the pending secret. ONLY for a secret whose expiry has passed
/// ([`PendingIdentity::forgettable_at`]) AFTER a Hello with the current secret was admitted
/// (`renewal::note_admitted_with_current`), or that is void because an enrolment replaced the
/// credentials; never because the expiry passed alone and never because a server answered
/// `Unauthenticated` (VEZHA-178 TL F1: every refusal of the server is that one answer). The
/// current secret was never touched.
pub fn discard_pending_in(data_dir: &Path) {
    let _ = std::fs::remove_file(data_dir.join(IDENTITY_PENDING_FILE));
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
    use crate::clock;
    let expiry = clock::from_unix(not_after.seconds, not_after.nanos as u32).unwrap_or_default();
    let renewal_threshold = clock::plus_days(clock::now(), 7);
    expiry <= renewal_threshold
}
