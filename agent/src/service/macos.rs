use std::fs;
use std::process::Command;

const PLIST_PATH: &str = "/Library/LaunchDaemons/io.vezha.agent.plist";
const LABEL: &str = "io.vezha.agent";

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

    let plist_content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_str}</string>
        <string>run</string>
        <string>--config</string>
        <string>/Library/Application Support/Vezha/agent.toml</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>VEZHA_AGENT_INSTALL_PATH</key>
        <string>{exe_str}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/vezha-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/vezha-agent.log</string>
</dict>
</plist>
"#
    );

    fs::write(PLIST_PATH, plist_content)?;

    Command::new("launchctl")
        .args(["load", "-w", PLIST_PATH])
        .status()?;

    tracing::info!("Installed and loaded launchd daemon: {}", LABEL);
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    Command::new("launchctl")
        .args(["unload", "-w", PLIST_PATH])
        .status()?;

    if std::path::Path::new(PLIST_PATH).exists() {
        fs::remove_file(PLIST_PATH)?;
    }

    tracing::info!("Uninstalled launchd daemon: {}", LABEL);
    Ok(())
}
