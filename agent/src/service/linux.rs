use std::fs;
use std::process::Command;

const SERVICE_NAME: &str = "vezha-agent";
const UNIT_PATH: &str = "/etc/systemd/system/vezha-agent.service";

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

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
