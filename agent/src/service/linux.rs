use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SERVICE_NAME: &str = "vezha-agent";
const UNIT_PATH: &str = "/etc/systemd/system/vezha-agent.service";
const DEFAULT_INSTALL_PATH: &str = "/usr/local/bin/vezha-agent";

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

    // Detect xsfx memfd or deleted binary — read via /proc/self/exe
    // (the kernel resolves it even for memfd/deleted files)
    let install_path: PathBuf =
        if exe_str.contains("memfd:") || exe_str.contains("(deleted)") {
            let dest = PathBuf::from(DEFAULT_INSTALL_PATH);
            ensure_parent_dir(&dest)?;
            copy_self_via_proc(&dest).map_err(|e| {
                format!(
                    "Cannot install: running from temporary path ({exe_str}). \
                     Failed to copy self to {}: {e}",
                    dest.display()
                )
            })?;
            set_executable(&dest)?;
            tracing::info!("Copied agent binary to {}", dest.display());
            dest
        } else {
            exe_path.clone()
        };

    let exe_str = install_path.to_string_lossy();

    let unit_content = format!(
        r#"[Unit]
Description=Vezha Server Monitoring Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exe_str} run --config /etc/vezha/agent.toml
Restart=always
RestartSec=5
User=root
Environment=RUST_LOG=info
Environment=VEZHA_AGENT_INSTALL_PATH={exe_str}

[Install]
WantedBy=multi-user.target
"#
    );

    fs::write(UNIT_PATH, unit_content)?;

    Command::new("systemctl").args(["daemon-reload"]).status()?;
    Command::new("systemctl").args(["enable", SERVICE_NAME]).status()?;
    Command::new("systemctl").args(["restart", SERVICE_NAME]).status()?;

    tracing::info!("Installed and started systemd service: {}", SERVICE_NAME);
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    Command::new("systemctl").args(["stop", SERVICE_NAME]).status()?;
    Command::new("systemctl").args(["disable", SERVICE_NAME]).status()?;

    if Path::new(UNIT_PATH).exists() {
        fs::remove_file(UNIT_PATH)?;
    }

    Command::new("systemctl").args(["daemon-reload"]).status()?;

    tracing::info!("Uninstalled systemd service: {}", SERVICE_NAME);
    Ok(())
}

fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Copy the currently running binary to `dest` by reading /proc/self/exe.
/// This works for xsfx memfd-backed binaries because the kernel resolves
/// /proc/self/exe to the real file content regardless of the on-disk path.
fn copy_self_via_proc(dest: &Path) -> std::io::Result<()> {
    // Read the full binary from /proc/self/exe (kernel gives real content)
    let data = fs::read("/proc/self/exe")?;
    fs::write(dest, data)?;
    Ok(())
}

fn set_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}
