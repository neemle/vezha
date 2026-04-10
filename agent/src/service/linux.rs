use std::fs;
use std::process::Command;

const SERVICE_NAME: &str = "vezha-agent";
const UNIT_PATH: &str = "/etc/systemd/system/vezha-agent.service";

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

    // Detect xsfx memfd or deleted binary — copy to /usr/local/bin first
    let exe_str = if exe_str.contains("memfd:") || exe_str.contains("(deleted)") {
        let dest = std::path::PathBuf::from("/usr/local/bin/vezha-agent");
        std::fs::copy(&exe_path, &dest).map_err(|e| {
            format!(
                "Cannot install: running from temporary path ({exe_str}). \
                 Failed to copy to /usr/local/bin/vezha-agent: {e}"
            )
        })?;
        // Set executable permission
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
        }
        tracing::info!("Copied agent binary to /usr/local/bin/vezha-agent");
        std::borrow::Cow::Borrowed("/usr/local/bin/vezha-agent")
    } else {
        exe_str
    };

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
    Command::new("systemctl").args(["start", SERVICE_NAME]).status()?;

    tracing::info!("Installed and started systemd service: {}", SERVICE_NAME);
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    Command::new("systemctl").args(["stop", SERVICE_NAME]).status()?;
    Command::new("systemctl").args(["disable", SERVICE_NAME]).status()?;

    if std::path::Path::new(UNIT_PATH).exists() {
        fs::remove_file(UNIT_PATH)?;
    }

    Command::new("systemctl").args(["daemon-reload"]).status()?;

    tracing::info!("Uninstalled systemd service: {}", SERVICE_NAME);
    Ok(())
}
