use std::fs;
use std::path::{Path, PathBuf};

/// Download the new agent binary, verify its SHA256, swap it in place of the
/// currently running executable, and exit so the service manager restarts us.
pub async fn perform_upgrade(
    url: &str,
    expected_sha256: &str,
    target_version: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!(
        "Upgrade requested: {} (sha={}, url={})",
        target_version,
        expected_sha256,
        url
    );

    if url.is_empty() {
        return Err("empty download_url".into());
    }
    if expected_sha256.is_empty() {
        return Err("empty expected_sha256".into());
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

    // 4. Make executable (unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    // 5. Platform-specific swap
    swap_binary(&install_path, &tmp_path)?;

    tracing::info!("Binary swapped. Restarting service...");
    // Give the CommandResult message a moment to flush over gRPC
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    restart_service();
    // If restart_service fails or returns (shouldn't), exit as fallback
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    std::process::exit(0);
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
        // Use cmd /c to restart in background — the current process will be killed
        tracing::info!("Executing: net stop VezhaAgent && net start VezhaAgent");
        let _ = std::process::Command::new("cmd")
            .args(["/c", "net stop VezhaAgent & net start VezhaAgent"])
            .spawn();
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
        if let Ok(output) = std::process::Command::new("sc")
            .args(["qc", "VezhaAgent"])
            .output()
        {
            let s = String::from_utf8_lossy(&output.stdout);
            for line in s.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("BINARY_PATH_NAME") {
                    if let Some(idx) = trimmed.find(':') {
                        let path = trimmed[idx + 1..].trim().trim_matches('"').to_string();
                        // May include args after exe
                        let exe = path.split_whitespace().next().unwrap_or("").to_string();
                        if !exe.is_empty() {
                            return Ok(PathBuf::from(exe));
                        }
                    }
                }
            }
        }
        return Ok(PathBuf::from(r"C:\Program Files\Vezha\vezha-agent.exe"));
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
    fs::rename(new_file, install)?;
    Ok(())
}
