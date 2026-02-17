use std::process::Command;

const SERVICE_NAME: &str = "VezhaAgent";

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

    // Use sc.exe to create the service
    let status = Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            &format!("binPath= \"{}\" run", exe_str),
            "start=", "auto",
            "DisplayName=", "Vezha Agent",
        ])
        .status()?;

    if !status.success() {
        return Err("Failed to create Windows service".into());
    }

    // Set description
    Command::new("sc")
        .args([
            "description",
            SERVICE_NAME,
            "Vezha Server Monitoring Agent",
        ])
        .status()?;

    // Start the service
    Command::new("sc")
        .args(["start", SERVICE_NAME])
        .status()?;

    tracing::info!("Installed and started Windows service: {}", SERVICE_NAME);
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    Command::new("sc")
        .args(["stop", SERVICE_NAME])
        .status()?;

    Command::new("sc")
        .args(["delete", SERVICE_NAME])
        .status()?;

    tracing::info!("Uninstalled Windows service: {}", SERVICE_NAME);
    Ok(())
}
