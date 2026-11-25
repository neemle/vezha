use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Build-time-embedded Ed25519 signing public key (hex-encoded, 64
/// chars = 32 bytes). Generated once by the operator on a workstation
/// (`openssl genpkey -algorithm Ed25519` → extract pubkey), committed
/// here. The matching private key lives outside this repo entirely
/// (1Password / hardware key) and is mirrored to a GitHub Actions
/// secret used at release time to sign each agent binary's update
/// message: NOT the SHA-256 alone but `version || os || arch || sha256
/// || expiry` (see [`signed_message`]; VEZHA-23 item 6), so that a
/// compromised cloud cannot replay an older signed binary (a downgrade)
/// or one of another platform, and a signature does not live forever.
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

/// The signature policy of [`perform_upgrade`], as a function of the embedded key and the signature
/// the cloud sent (TASK-040-B; VEZHA-23 item 6 keeps it exactly, so that it can be pinned for both
/// states of the key):
///
/// | embedded key | signature sent | result |
/// |---|---|---|
/// | set | set | Ok: verify after the download (scope and signature) |
/// | set | empty | refused: signed updates required |
/// | empty | empty | Ok: the legacy, unsigned flow |
/// | empty | set | refused: **the ordering trap**: a build WITHOUT the key refuses an update that carries a signature, so the first release that ships a `.sig` stops every keyless agent from self-updating (see TESTING.md `## VEZHA-23 fix batch (agent)`, owner note on the rollout order) |
fn signature_policy(pubkey_hex: &str, signature_b64: &str) -> Result<(), String> {
    if !pubkey_hex.is_empty() && signature_b64.is_empty() {
        return Err(
            "signed updates required but cloud sent no signature; \
             refusing to upgrade"
                .to_string(),
        );
    }
    if pubkey_hex.is_empty() && !signature_b64.is_empty() {
        return Err(
            "agent has no embedded signing pubkey but cloud supplied a \
             signature; refusing to upgrade until the pubkey is deployed"
                .to_string(),
        );
    }
    Ok(())
}

/// The running build, against which a signed update is judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunningBuild {
    pub version: String,
    pub os: String,
    pub arch: String,
}

impl RunningBuild {
    pub(crate) fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        }
    }
}

/// What an `UpgradeAgent` command says about the scope of the signature, besides the version
/// (`target_version`): the platform the binary is for and when the signature stops being valid.
/// All three are optional on the wire (no backend sends them yet); with a key embedded, a missing
/// expiry refuses the update, and a missing platform means "the running one" (a signature made for
/// another platform then fails to verify).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateScope {
    /// `target_os` (`linux`, `macos`, `windows`: Rust's `std::env::consts::OS`)
    pub os: Option<String>,
    /// `target_arch` (`x86_64`, `aarch64`: `std::env::consts::ARCH`)
    pub arch: Option<String>,
    /// `signature_expires`: unix seconds, ASCII digits only
    pub expiry_unix: Option<u64>,
}

/// The scope of an `UpgradeAgent` command (see [`UpdateScope`]).
pub fn scope_from_params(params: &std::collections::HashMap<String, String>) -> UpdateScope {
    let text = |k: &str| params.get(k).filter(|v| !v.is_empty()).cloned();
    let expiry_unix = params
        .get("signature_expires")
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok());
    UpdateScope {
        os: text("target_os"),
        arch: text("target_arch"),
        expiry_unix,
    }
}

/// A version as `(numeric core, pre-release identifiers)`: `0.8.36`, `v0.8.36`, `1.2`,
/// `0.9.0-rc.1`, `0.9.0+build5`. Rules (SemVer 2.0.0, with the leniency the agent's own tags
/// need: an optional `v` prefix, one to six numeric core parts):
///
/// * the BUILD METADATA after the first `+` is one or more dot-separated identifiers of
///   `[0-9A-Za-z-]`, none of them empty (VEZHA-23 QA-fix batch 2, F7; it used to be dropped before
///   any check, so a version could carry a newline or an escape sequence into the log and into the
///   signed message). It takes no part in the comparison.
/// * the PRE-RELEASE after the first `-` of the rest is one or more dot-separated identifiers of
///   `[0-9A-Za-z-]`, none empty, and a numeric identifier has no leading zero (`rc.01` is not a
///   version).
///
/// `None` for anything else (empty, a non-numeric core, an unexpected character): an update whose
/// version cannot be read is refused.
fn parse_version(v: &str) -> Option<(Vec<u64>, Option<Vec<String>>)> {
    fn identifiers_ok(s: &str) -> bool {
        !s.is_empty()
            && s.split('.').all(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let (v, build) = match v.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (v, None),
    };
    if let Some(b) = build {
        if !identifiers_ok(b) {
            return None;
        }
    }
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let pre = match pre {
        None => None,
        Some(p) => {
            if !identifiers_ok(p) {
                return None;
            }
            let ids: Vec<String> = p.split('.').map(str::to_string).collect();
            // SemVer: a numeric identifier must not have a leading zero
            if ids.iter().any(|id| {
                id.len() > 1 && id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
            }) {
                return None;
            }
            Some(ids)
        }
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 6 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for p in parts {
        if p.is_empty() || p.len() > 18 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u64>().ok()?);
    }
    while nums.len() > 1 && nums.last() == Some(&0) {
        nums.pop(); // 1.2.0 == 1.2
    }
    Some((nums, pre))
}

/// Compares two pre-release identifier lists by SemVer 2.0.0 precedence: identifiers are compared
/// one by one from the left; two numeric identifiers by their NUMERIC value (`rc.2 < rc.10`; a
/// length-then-text comparison, so that no identifier can overflow), two others as ASCII text, a
/// numeric one is lower than a non-numeric one; if all common identifiers are equal, the longer
/// list is the higher (`rc < rc.1`).
fn cmp_prerelease(a: &[String], b: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let numeric = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (numeric(x), numeric(y)) {
            (true, true) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Is `candidate` STRICTLY newer than `running`? A pre-release is older than its release
/// (`0.9.0-rc.1 < 0.9.0`); two pre-releases of the same core are compared by SemVer precedence
/// (numeric identifiers numerically: `rc.2 < rc.10`; see [`cmp_prerelease`]). Build metadata is
/// ignored. Equal is not newer. `Err` if either cannot be read.
pub(crate) fn is_strictly_newer(candidate: &str, running: &str) -> Result<bool, String> {
    let (c_core, c_pre) = parse_version(candidate)
        .ok_or_else(|| "the update's version is not a version number".to_string())?;
    let (r_core, r_pre) = parse_version(running)
        .ok_or_else(|| "this agent's own version is not a version number".to_string())?;
    Ok(match c_core.cmp(&r_core) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&c_pre, &r_pre) {
            (None, None) => false,
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(c), Some(r)) => cmp_prerelease(c, r) == std::cmp::Ordering::Greater,
        },
    })
}

/// What the signature of an update covers, once the scope has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub expiry_unix: u64,
}

/// The cheap refusals of a SIGNED update, made before anything is downloaded: the version must be
/// strictly newer than the running one (no downgrade, no replay of the same release), the platform
/// must be the running one, the signature must carry an expiry and it must not have passed.
/// Returns the claim the signature is then verified over.
pub(crate) fn check_update_scope(
    running: &RunningBuild,
    target_version: &str,
    scope: &UpdateScope,
    now_unix: u64,
) -> Result<Claim, String> {
    if !is_strictly_newer(target_version, &running.version)? {
        return Err(format!(
            "refusing a downgrade or a repeat: the update is version {target_version}, this \
             agent is {}",
            running.version
        ));
    }
    let os = match &scope.os {
        Some(o) if *o != running.os => {
            return Err(format!(
                "the update is for the operating system {o}, this agent runs on {}",
                running.os
            ))
        }
        _ => running.os.clone(),
    };
    let arch = match &scope.arch {
        Some(a) if *a != running.arch => {
            return Err(format!(
                "the update is for the architecture {a}, this agent runs on {}",
                running.arch
            ))
        }
        _ => running.arch.clone(),
    };
    let Some(expiry_unix) = scope.expiry_unix else {
        return Err("the signed update carries no expiry".to_string());
    };
    if expiry_unix <= now_unix {
        return Err(format!(
            "the signature expired (at {expiry_unix}, it is now {now_unix})"
        ));
    }
    Ok(Claim {
        version: target_version.to_string(),
        os,
        arch,
        expiry_unix,
    })
}

/// The claim a signature will be verified over, or `None` when no key is embedded (the legacy
/// flow: no scope is enforced, an unsigned update is accepted, exactly as before VEZHA-23 item 6).
fn claim_for(
    pubkey_hex: &str,
    running: &RunningBuild,
    target_version: &str,
    scope: &UpdateScope,
    now_unix: u64,
) -> Result<Option<Claim>, String> {
    if pubkey_hex.is_empty() {
        return Ok(None);
    }
    check_update_scope(running, target_version, scope, now_unix).map(Some)
}

/// The exact bytes an update signature is made over:
///
/// ```text
/// "vezha-agent-update/v1\n" version "\n" os "\n" arch "\n" sha256_hex_lowercase "\n" expiry_unix_decimal
/// ```
///
/// that is `version || os || arch || sha256 || expiry` with a domain-separation prefix and `\n`
/// between the fields (a field never contains one: [`parse_version`] limits the version to
/// `[0-9A-Za-z.+-]`, the platform names are compared with the running build's, the hash is hex and
/// the expiry digits), so two different tuples can never give the same message. A release signer
/// must produce exactly this message (Ed25519 over these bytes, the signature base64 as before).
pub(crate) fn signed_message(claim: &Claim, sha256: &[u8; 32]) -> Vec<u8> {
    let hex: String = sha256.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "vezha-agent-update/v1\n{}\n{}\n{}\n{}\n{}",
        claim.version, claim.os, claim.arch, hex, claim.expiry_unix
    )
    .into_bytes()
}

/// Verifies the Ed25519 signature of an update (see [`signed_message`]) against `pubkey_hex`.
/// `verify_strict` rejects malleable signatures and weak keys. The scope (version, platform,
/// expiry) is checked by [`check_update_scope`]; this checks that the signature covers exactly it.
pub(crate) fn verify_update_signature(
    pubkey_hex: &str,
    claim: &Claim,
    sha_hex: &str,
    sig_b64: &str,
) -> Result<(), String> {
    use base64::Engine;
    use ed25519_dalek::{Signature, VerifyingKey};

    let sha_bytes = hex_decode(sha_hex.trim()).ok_or_else(|| "invalid sha256 hex".to_string())?;
    let sha: [u8; 32] = sha_bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("sha256 must be 32 bytes, got {}", sha_bytes.len()))?;
    let pub_bytes = hex_decode(pubkey_hex)
        .ok_or_else(|| "embedded SIGNING_PUBKEY_HEX is malformed".to_string())?;
    let pub_arr: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes")?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("pubkey: {e}"))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| format!("signature base64: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "signature must be 64 bytes")?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(&signed_message(claim, &sha), &signature)
        .map_err(|e| format!("verify: {e}"))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Download the new agent binary, verify its SHA256 + Ed25519
/// signature, swap it in place of the currently running executable,
/// and exit so the service manager restarts us.
///
/// The form without a scope (no platform, no expiry): what the tests of the download and of the
/// unsigned flow call; the agent itself calls [`perform_upgrade_scoped`].
#[cfg(test)]
pub async fn perform_upgrade(
    url: &str,
    expected_sha256: &str,
    target_version: &str,
    signature_b64: &str,
    expected_size: Option<u64>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    perform_upgrade_scoped(
        url,
        expected_sha256,
        target_version,
        signature_b64,
        expected_size,
        &UpdateScope::default(),
    )
    .await
}

/// [`perform_upgrade`] with the scope of the signature (platform, expiry) the command carried.
/// With no key embedded the scope is not used (the legacy flow is unchanged); with a key, the
/// update is refused unless it is strictly newer, for this platform, unexpired and signed over
/// `version || os || arch || sha256 || expiry` (see [`signed_message`]).
pub async fn perform_upgrade_scoped(
    url: &str,
    expected_sha256: &str,
    target_version: &str,
    signature_b64: &str,
    expected_size: Option<u64>,
    scope: &UpdateScope,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    perform_upgrade_with_key(
        SIGNING_PUBKEY_HEX,
        url,
        expected_sha256,
        target_version,
        signature_b64,
        expected_size,
        scope,
        restart_after_swap,
    )
    .await
}

/// What the agent does once the new binary is in place: keep the upgrade slot until the process is
/// gone (no second upgrade in the meantime), return first so that the caller can send the success
/// `CommandResult` over gRPC, then restart after a short grace period.
fn restart_after_swap(slot: UpgradeSlot) {
    // Keep the slot until the process is gone: no second upgrade in the meantime.
    std::mem::forget(slot);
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
}

/// The upgrade, with the verifying key and the post-install step as PARAMETERS (VEZHA-23 QA-fix
/// batch 2, F9). The agent calls it with [`SIGNING_PUBKEY_HEX`] (the production default, `""`
/// today: the legacy flow, unchanged) and [`restart_after_swap`]; the tests call it with a test key
/// so that the KEYED path (scope before the download, the signature after it, the refusal, the
/// swap only after a good signature) is executed by behavioural tests, and with an `after_swap`
/// that does not restart the test process.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn perform_upgrade_with_key(
    pubkey_hex: &str,
    url: &str,
    expected_sha256: &str,
    target_version: &str,
    signature_b64: &str,
    expected_size: Option<u64>,
    scope: &UpdateScope,
    after_swap: impl FnOnce(UpgradeSlot),
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!(
        "Upgrade requested: {} (sha={}, url={}, signed={}, size={:?})",
        target_version,
        expected_sha256,
        url,
        !signature_b64.is_empty(),
        expected_size,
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
    signature_policy(pubkey_hex, signature_b64)?;
    // VEZHA-23 item 6: with a key, the scope the signature claims is enforced BEFORE the download
    // (downgrade, platform, expiry) and the signature is verified over it after.
    let claim = claim_for(
        pubkey_hex,
        &RunningBuild::current(),
        target_version,
        scope,
        now_unix(),
    )?;

    // One upgrade at a time (see UPGRADE_RUNNING).
    let slot = UpgradeSlot::take().ok_or("another upgrade is already running")?;

    // 1. Find the install path (NOT current_exe, which is memfd for xsfx)
    let install_path = resolve_install_path()?;
    tracing::info!("Install path: {}", install_path.display());

    // 2. Download the new binary next to the install path
    let tmp_path = upgrade_temp_path(&install_path);
    // Clean up any leftover from a previous failed attempt
    let _ = fs::remove_file(&tmp_path);
    // The downloaded file goes with this guard unless the swap succeeds: a failure after the
    // download (signature, permissions, the swap) leaves no verified-looking binary next to the
    // install (the download removes its own file on its own failures).
    let mut tmp_guard = RemoveOnDrop::new(&tmp_path);
    // 3. Download (bounded, streamed, hashed as it arrives) and verify SHA256
    let actual_sha = download_verified(
        url,
        expected_sha256,
        &tmp_path,
        &download_limits(expected_size),
    )
    .await?;

    // 4. Verify the Ed25519 signature over (version, os, arch, sha256, expiry) when enforced.
    if let Some(claim) = &claim {
        if let Err(e) = verify_update_signature(pubkey_hex, claim, &actual_sha, signature_b64) {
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
    tmp_guard.keep();

    tracing::info!("Binary swapped. Restarting service shortly...");
    after_swap(slot);
    Ok(())
}

/// Where an upgrade downloads the new binary: next to the install (the swap is a rename inside
/// one directory), named `<install>.new`.
fn upgrade_temp_path(install: &Path) -> PathBuf {
    install.with_extension("new")
}

/// Remove the `<install>.new` an upgrade that died half way (a crash, a power cut, a kill during
/// the download) left next to `install`: up to the size cap of the download, and nothing ever
/// reads it again. Returns whether a file was removed. A link at that name is removed, never its
/// target.
fn sweep_stale_download(install: &Path) -> bool {
    fs::remove_file(upgrade_temp_path(install)).is_ok()
}

/// At start-up (`run`, `service`): sweep what an interrupted upgrade left next to the install.
/// The file is only ever written by an upgrade of this agent, whose process is gone when a new one
/// starts; if a second agent process happens to be mid-download, its upgrade fails (its rename finds
/// no file) and nothing is installed.
pub fn cleanup_stale_download() {
    if let Ok(install) = resolve_install_path() {
        if sweep_stale_download(&install) {
            tracing::info!(
                "removed the leftover {} of an interrupted upgrade",
                upgrade_temp_path(&install).display()
            );
        }
    }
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

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The largest body an upgrade download may have when the cloud did not say how big the binary
/// is (an older backend sends no `expected_size`), and the ceiling when it did. The agent
/// binaries are a few tens of megabytes; this is a limit on what an unbounded body can cost, not
/// a size to aim at (VEZHA-225).
pub const MAX_UPGRADE_BYTES: u64 = 256 * 1024 * 1024;
/// The bound on the whole download, connect to the last byte: a server that sends a byte a
/// minute cannot hold the upgrade (and its temp file) open forever.
pub const UPGRADE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
/// The bound on opening the connection.
pub const UPGRADE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// The redirects of the same host one download follows (a proxy's http -> https hop and a CDN
/// path rewrite are the usual ones).
const MAX_UPGRADE_REDIRECTS: usize = 3;

/// What one upgrade download may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadLimits {
    /// The body may not be longer than this (a longer `Content-Length` is refused before the body
    /// is read, a stream without one is cut at the limit).
    pub max_bytes: u64,
    /// Connect to the last byte.
    pub total_timeout: Duration,
    pub connect_timeout: Duration,
}

/// The `expected_size` parameter of an upgrade command: a whole number of bytes written with
/// ASCII digits only; anything else (absent, empty, signed, spaced, too big for a `u64`) is
/// "no size", and the download is then bounded by [`MAX_UPGRADE_BYTES`].
pub fn expected_size_param(params: &std::collections::HashMap<String, String>) -> Option<u64> {
    let value = params.get("expected_size")?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

/// The limits for a download of a binary the cloud says is `expected_size` bytes: exactly that
/// size (the SHA-256 would refuse any other length anyway), never above [`MAX_UPGRADE_BYTES`];
/// without a usable size, [`MAX_UPGRADE_BYTES`].
pub fn download_limits(expected_size: Option<u64>) -> DownloadLimits {
    let max_bytes = match expected_size {
        Some(n) if n > 0 => n.min(MAX_UPGRADE_BYTES),
        _ => MAX_UPGRADE_BYTES,
    };
    DownloadLimits {
        max_bytes,
        total_timeout: UPGRADE_DOWNLOAD_TIMEOUT,
        connect_timeout: UPGRADE_CONNECT_TIMEOUT,
    }
}

/// Download `url` to `dest` under `limits`, streaming: the body goes to the file chunk by chunk
/// while its SHA-256 is computed, nothing is held in memory but one chunk, and the file is
/// removed on any failure. Returns the SHA-256 (lowercase hex) of what was written.
async fn download_file(
    url: &str,
    dest: &Path,
    limits: &DownloadLimits,
) -> Result<String, BoxError> {
    // The file goes with the guard unless the download ends well: an error, a timeout, and also a
    // future that is dropped half way (the task was aborted) leave nothing next to the install.
    let mut guard = RemoveOnDrop::new(dest);
    let outcome = match tokio::time::timeout(
        limits.total_timeout,
        download_stream(url, dest, limits),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(format!(
            "download timed out after {} s",
            limits.total_timeout.as_secs_f64()
        )
        .into()),
    };
    if outcome.is_ok() {
        guard.keep();
    }
    outcome
}

/// Removes a file when dropped, unless [`RemoveOnDrop::keep`] was called.
struct RemoveOnDrop<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> RemoveOnDrop<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn keep(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// Only one upgrade at a time: two downloads to the same temp file would leave the installed
/// binary a mix of the two (the first to finish renames the file the second is still writing
/// into place), and the restart of the first would then run a half-written binary.
static UPGRADE_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The right to upgrade; released when dropped (an error, a cancelled task). A successful upgrade
/// keeps it until the process exits (a second command in the 2 s before the restart is refused).
pub(crate) struct UpgradeSlot;

impl UpgradeSlot {
    fn take() -> Option<Self> {
        use std::sync::atomic::Ordering;
        UPGRADE_RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for UpgradeSlot {
    fn drop(&mut self) {
        UPGRADE_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

async fn download_stream(
    url: &str,
    dest: &Path,
    limits: &DownloadLimits,
) -> Result<String, BoxError> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;

    let origin = reqwest::Url::parse(url).map_err(|e| format!("invalid download_url: {e}"))?;
    if !matches!(origin.scheme(), "http" | "https") {
        return Err(format!(
            "download refused: scheme {:?} is not http(s)",
            origin.scheme()
        )
        .into());
    }
    let client = reqwest::Client::builder()
        .connect_timeout(limits.connect_timeout)
        .redirect(same_host_redirects(&origin))
        .build()?;
    let mut response = client.get(origin).send().await?;
    let status = response.status();
    if status.is_redirection() {
        // The policy stopped it: another host, a drop from https to http, or too many hops.
        let to = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("?");
        return Err(format!(
            "download refused: redirect ({status}) to {to} not followed (another host, \
             https to http, or too many redirects)"
        )
        .into());
    }
    if !status.is_success() {
        return Err(format!("download failed: HTTP {status}").into());
    }
    if let Some(len) = response.content_length() {
        if len > limits.max_bytes {
            return Err(format!(
                "download refused: Content-Length {len} exceeds the limit of {} bytes",
                limits.max_bytes
            )
            .into());
        }
    }

    // A fresh file that is ours alone: `create_new` (O_EXCL) never follows a symlink left at the
    // name, and 0600 until the hash has passed (the swap makes it executable).
    let _ = fs::remove_file(dest);
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(dest).await?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = response.chunk().await? {
        written += chunk.len() as u64;
        if written > limits.max_bytes {
            return Err(format!(
                "download refused: the body exceeds the limit of {} bytes",
                limits.max_bytes
            )
            .into());
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Whether the download that started at `origin` may follow a redirect to `next`, after the
/// requests in `previous` (the first of them is the `origin` itself): the same host AND the same
/// port (a redirect to another port of the host reaches another service of it), the one exception
/// being a proxy's plain `http` -> `https` hop between the default ports; never from https to
/// http; no user info in the target; at most [`MAX_UPGRADE_REDIRECTS`] redirects.
fn redirect_allowed(origin: &reqwest::Url, previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    let same_host = match (origin.host_str(), next.host_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let same_port = next.port_or_known_default() == origin.port_or_known_default();
    let default_ports_upgrade = origin.scheme() == "http"
        && origin.port().is_none()
        && next.scheme() == "https"
        && next.port().is_none();
    let downgrade =
        next.scheme() == "http" && previous.last().is_some_and(|prev| prev.scheme() == "https");
    let user_info = !next.username().is_empty() || next.password().is_some();
    same_host
        && (same_port || default_ports_upgrade)
        && !downgrade
        && !user_info
        && previous.len() <= MAX_UPGRADE_REDIRECTS
}

/// The redirect policy of a download: [`redirect_allowed`]; anything else is stopped (the 3xx
/// answer comes back and [`download_stream`] refuses it).
fn same_host_redirects(origin: &reqwest::Url) -> reqwest::redirect::Policy {
    let origin = origin.clone();
    reqwest::redirect::Policy::custom(move |attempt| {
        if redirect_allowed(&origin, attempt.previous(), attempt.url()) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Download to `dest` and check the SHA-256: on a mismatch (or any failure) `dest` is gone.
async fn download_verified(
    url: &str,
    expected_sha256: &str,
    dest: &Path,
    limits: &DownloadLimits,
) -> Result<String, BoxError> {
    let actual_sha = download_file(url, dest, limits).await?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(dest);
        return Err(format!(
            "checksum mismatch: expected {}, got {}",
            expected_sha256, actual_sha
        )
        .into());
    }
    Ok(actual_sha)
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

#[cfg(test)]
mod tests;
