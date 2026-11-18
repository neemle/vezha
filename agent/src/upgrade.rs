use std::fs;
use std::path::{Path, PathBuf};

/// Build-time-embedded Ed25519 signing public key (hex-encoded, 64
/// chars = 32 bytes). Generated once by the operator on a workstation
/// (`openssl genpkey -algorithm Ed25519` → extract pubkey), committed
/// here. The matching private key lives outside this repo entirely
/// (1Password / hardware key) and is mirrored to a GitHub Actions
/// secret used at release time to sign each agent binary's SHA256.
///
/// When this constant is empty (current default during rollout),
/// the agent accepts unsigned updates — preserves the legacy flow
/// for fleets that haven't completed the signing-key setup yet.
/// When non-empty, every upgrade MUST carry a valid signature or
/// the update is refused. This is the kill-switch path the audit
/// (TASK-040-B, CRITICAL) wanted: a compromised cloud can no longer
/// hand the agent any binary it likes by pairing it with a matching
/// SHA256.
pub const SIGNING_PUBKEY_HEX: &str = "";

/// Download the new agent binary, verify its SHA256 + Ed25519
/// signature, swap it in place of the currently running executable,
/// and exit so the service manager restarts us.
pub async fn perform_upgrade(
    url: &str,
    expected_sha256: &str,
    target_version: &str,
    signature_b64: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!(
        "Upgrade requested: {} (sha={}, url={}, signed={})",
        target_version,
        expected_sha256,
        url,
        !signature_b64.is_empty(),
    );

    if url.is_empty() {
        return Err("empty download_url".into());
    }
    if expected_sha256.is_empty() {
        return Err("empty expected_sha256".into());
    }

    // TASK-040-B — signature policy.
    //   * pubkey set + sig set     → verify; refuse on mismatch.
    //   * pubkey set + sig empty   → refuse (caller misconfigured).
    //   * pubkey empty + sig empty → legacy mode, accept.
    //   * pubkey empty + sig set   → refuse (operator hasn't deployed
    //                                 the pubkey yet; would silently
    //                                 succeed-without-verify otherwise).
    if !SIGNING_PUBKEY_HEX.is_empty() && signature_b64.is_empty() {
        return Err(
            "signed updates required but cloud sent no signature; \
             refusing to upgrade"
                .into(),
        );
    }
    if SIGNING_PUBKEY_HEX.is_empty() && !signature_b64.is_empty() {
        return Err(
            "agent has no embedded signing pubkey but cloud supplied a \
             signature; refusing to upgrade until the pubkey is deployed"
                .into(),
        );
    }

    // 1. Find the install path (NOT current_exe, which is memfd for xsfx)
    let install_path = resolve_install_path()?;
    tracing::info!("Install path: {}", install_path.display());

    // 2. Download the new binary next to the install path
    let tmp_path = install_path.with_extension("new");
    // Clean up any leftover from a previous failed attempt
    let _ = fs::remove_file(&tmp_path);
    download_file(url, &tmp_path).await?;

    // 3. Verify SHA256
    let actual_sha = sha256_file(&tmp_path)?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "checksum mismatch: expected {}, got {}",
            expected_sha256, actual_sha
        )
        .into());
    }

    // 4. Verify Ed25519 signature over the SHA256 bytes (when enforced).
    if !SIGNING_PUBKEY_HEX.is_empty() {
        if let Err(e) = verify_signature(&actual_sha, signature_b64) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("signature verification failed: {e}").into());
        }
        tracing::info!("agent binary signature verified");
    }

    // 5. Make executable (unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    // 6. Platform-specific swap
    swap_binary(&install_path, &tmp_path)?;

    tracing::info!("Binary swapped. Restarting service shortly...");
    // Return first so the caller can send the success CommandResult over
    // gRPC (previously the process exited before it was ever sent), then
    // restart after a short grace period.
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        restart_service();
        // If restart_service fails or returns (shouldn't), exit as fallback
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        std::process::exit(0);
    });
    Ok(())
}

/// Windows: delete the `.old` binary a previous auto-update renamed
/// itself to (a running exe can be renamed but not deleted). Called at
/// startup of the new version.
#[cfg(windows)]
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = fs::remove_file(exe.with_extension("old"));
    }
}

/// Verify the Ed25519 signature over the binary's SHA256 (32 bytes)
/// against the embedded `SIGNING_PUBKEY_HEX`. Returns Ok(()) on
/// match, Err with a short reason otherwise.
///
/// Signing scheme (must match the release CI):
///   message  = sha256_bytes  (the binary's hash, raw 32 bytes —
///                              NOT the hex string)
///   pubkey   = SIGNING_PUBKEY_HEX as bytes (32 bytes Ed25519)
///   sig      = ed25519::Signature, base64-encoded for transport
fn verify_signature(sha_hex: &str, sig_b64: &str) -> Result<(), String> {
    use base64::Engine;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    // The Hello/UpgradeAgent params carry hex strings; convert back to
    // raw bytes for the signature check.
    let sha_bytes = hex_decode(sha_hex.trim())
        .ok_or_else(|| "invalid sha256 hex".to_string())?;
    if sha_bytes.len() != 32 {
        return Err(format!("sha256 must be 32 bytes, got {}", sha_bytes.len()));
    }

    let pub_bytes = hex_decode(SIGNING_PUBKEY_HEX)
        .ok_or_else(|| "embedded SIGNING_PUBKEY_HEX is malformed".to_string())?;
    let pub_arr: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes")?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("pubkey: {e}"))?;

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| format!("signature base64: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "signature must be 64 bytes")?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(&sha_bytes, &signature)
        .map_err(|e| format!("verify: {e}"))
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Restart the agent service via the platform's service manager.
/// This replaces the running process with the new binary.
fn restart_service() {
    #[cfg(target_os = "linux")]
    {
        tracing::info!("Executing: systemctl restart vezha-agent");
        let _ = std::process::Command::new("systemctl")
            .args(["restart", "vezha-agent"])
            .spawn();
    }

    #[cfg(target_os = "macos")]
    {
        // launchctl kickstart restarts a running service
        tracing::info!("Executing: launchctl kickstart -k system/io.vezha.agent");
        let _ = std::process::Command::new("launchctl")
            .args(["kickstart", "-k", "system/io.vezha.agent"])
            .spawn();
    }

    #[cfg(target_os = "windows")]
    {
        if crate::service::AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {
            // Service: nothing to do here. The caller exits the process
            // without reporting STOPPED, which the SCM treats as a
            // failure and restarts us per the recovery actions that
            // `install` configured — the same "exit and let the service
            // manager restart us" model as systemd on Linux.
            tracing::info!("Exiting so the Service Control Manager restarts the new binary");
        } else if let Ok(exe) = std::env::current_exe() {
            // Foreground `run` (console): there is no supervisor, so
            // relaunch ourselves detached from this console.
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            tracing::info!("Relaunching {} (foreground mode)", exe.display());
            let _ = std::process::Command::new(exe)
                .arg("run")
                .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
                .spawn();
        }
    }
}

fn resolve_install_path() -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    // Priority:
    // 1. VEZHA_AGENT_INSTALL_PATH env var (set by install command)
    // 2. Parse /etc/systemd/system/vezha-agent.service ExecStart
    // 3. Parse /Library/LaunchDaemons/io.vezha.agent.plist on macOS
    // 4. Query Windows service "vezha-agent" binary path
    // 5. Default path per platform

    if let Ok(p) = std::env::var("VEZHA_AGENT_INSTALL_PATH") {
        let path = PathBuf::from(p);
        if path.exists() {
            return Ok(path);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = fs::read_to_string("/etc/systemd/system/vezha-agent.service") {
            for line in content.lines() {
                if let Some(exec) = line.trim().strip_prefix("ExecStart=") {
                    let path = exec.split_whitespace().next().unwrap_or("").to_string();
                    if !path.is_empty()
                        && !path.contains("memfd")
                        && !path.contains("(deleted)")
                    {
                        return Ok(PathBuf::from(path));
                    }
                }
            }
        }
        return Ok(PathBuf::from("/usr/local/bin/vezha-agent"));
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(content) = fs::read_to_string("/Library/LaunchDaemons/io.vezha.agent.plist") {
            if let Some(start) = content.find("<key>ProgramArguments</key>") {
                let rest = &content[start..];
                if let Some(arr_start) = rest.find("<string>") {
                    let arr = &rest[arr_start + 8..];
                    if let Some(arr_end) = arr.find("</string>") {
                        let path = &arr[..arr_end];
                        if !path.is_empty() {
                            return Ok(PathBuf::from(path));
                        }
                    }
                }
            }
        }
        return Ok(PathBuf::from("/usr/local/bin/vezha-agent"));
    }

    #[cfg(target_os = "windows")]
    {
        // A Windows exe is a real file on disk (no memfd tricks), so the
        // running image *is* the install path. This replaces the old
        // `sc qc` parsing, which kept the trailing quote of the quoted
        // binPath and split paths on spaces ("C:\Program Files\…").
        return Ok(std::env::current_exe()?);
    }

    #[allow(unreachable_code)]
    Err("unsupported platform".into())
}

async fn download_file(
    url: &str,
    dest: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let response = reqwest::Client::new().get(url).send().await?;
    if !response.status().is_success() {
        return Err(format!("download failed: HTTP {}", response.status()).into());
    }
    let bytes = response.bytes().await?;
    fs::write(dest, &bytes)?;
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    use sha2::{Digest, Sha256};
    let data = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(unix)]
fn swap_binary(
    install: &Path,
    new_file: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Atomic rename works on Linux/macOS even when the old file is being executed.
    // The kernel holds the old inode open via the running process; the new file
    // takes over the path for future execs.
    fs::rename(new_file, install)?;
    Ok(())
}

#[cfg(windows)]
fn swap_binary(
    install: &Path,
    new_file: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Windows can't rename a running exe directly. Trick: rename the running
    // exe to a .old path first, THEN put the new file at the original path.
    // The running process continues executing from the renamed file.
    let old_path = install.with_extension("old");
    // Clean up any prior .old from a previous upgrade
    let _ = fs::remove_file(&old_path);
    fs::rename(install, &old_path)?;
    if let Err(e) = fs::rename(new_file, install) {
        // Don't leave the install path empty: put the old binary back.
        let _ = fs::rename(&old_path, install);
        return Err(e.into());
    }
    Ok(())
}
