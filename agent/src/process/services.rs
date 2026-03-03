use crate::grpc::proto::ServiceInfo;

/// Collect system services. Linux uses systemctl, macOS uses launchctl.
pub fn collect_services() -> Vec<ServiceInfo> {
    match try_collect() {
        Ok(services) => services,
        Err(e) => {
            tracing::debug!("Service collection unavailable: {}", e);
            Vec::new()
        }
    }
}

#[cfg(target_os = "linux")]
fn try_collect() -> Result<Vec<ServiceInfo>, Box<dyn std::error::Error>> {
    collect_systemd_services()
}

#[cfg(target_os = "macos")]
fn try_collect() -> Result<Vec<ServiceInfo>, Box<dyn std::error::Error>> {
    collect_launchd_services()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn try_collect() -> Result<Vec<ServiceInfo>, Box<dyn std::error::Error>> {
    Ok(Vec::new())
}

/// Collect systemd services via `systemctl list-units --type=service --all --no-pager --no-legend`.
#[cfg(target_os = "linux")]
fn collect_systemd_services() -> Result<Vec<ServiceInfo>, Box<dyn std::error::Error>> {
    let agent_unit = detect_agent_unit();

    // list-units gives: UNIT LOAD ACTIVE SUB DESCRIPTION
    let output = std::process::Command::new("systemctl")
        .args(["list-units", "--type=service", "--all", "--no-pager", "--no-legend"])
        .output()?;

    if !output.status.success() {
        return Err("systemctl failed".into());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut services = Vec::new();

    // Also get enabled/disabled state
    let enabled_map = collect_enabled_map();

    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Format: "● unit.service  loaded failed failed  Description text"
        // or:     "  unit.service  loaded active running Description text"
        let line = line.trim_start_matches('●').trim_start();
        let parts: Vec<&str> = line.splitn(5, char::is_whitespace).collect();
        if parts.len() < 5 {
            continue;
        }

        let unit_name = parts[0].trim();
        if unit_name.is_empty() || !unit_name.ends_with(".service") {
            continue;
        }

        // Skip template units (e.g. "getty@.service")
        if unit_name.contains('@') && unit_name.contains("@.") {
            continue;
        }

        let _load = parts[1].trim();
        let active = parts[2].trim();
        let sub = parts[3].trim();
        let description = parts[4..].join(" ").trim().to_string();

        let status = match (active, sub) {
            ("active", "running") => "running",
            ("active", _) => "active",
            ("failed", _) => "failed",
            ("inactive", _) => "stopped",
            _ => "inactive",
        };

        let enabled = enabled_map
            .get(unit_name)
            .map(|s| s == "enabled" || s == "static")
            .unwrap_or(false);

        let is_agent = agent_unit
            .as_ref()
            .map(|a| a == unit_name)
            .unwrap_or(false);

        services.push(ServiceInfo {
            name: unit_name.to_string(),
            display_name: unit_name
                .strip_suffix(".service")
                .unwrap_or(unit_name)
                .to_string(),
            status: status.to_string(),
            enabled,
            description,
            is_agent,
        });
    }

    Ok(services)
}

/// Build a map of unit name → enabled state.
#[cfg(target_os = "linux")]
fn collect_enabled_map() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(output) = std::process::Command::new("systemctl")
        .args([
            "list-unit-files",
            "--type=service",
            "--no-pager",
            "--no-legend",
        ])
        .output()
    else {
        return map;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            map.insert(parts[0].to_string(), parts[1].to_string());
        }
    }
    map
}

/// Detect the agent's own systemd unit name.
#[cfg(target_os = "linux")]
fn detect_agent_unit() -> Option<String> {
    let pid = std::process::id();
    let path = format!("/proc/{}/cgroup", pid);
    let content = std::fs::read_to_string(&path).ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        for segment in parts[2].rsplit('/') {
            if segment.ends_with(".service") {
                return Some(segment.to_string());
            }
        }
    }
    None
}

/// Collect launchd services via `launchctl list`.
#[cfg(target_os = "macos")]
fn collect_launchd_services() -> Result<Vec<ServiceInfo>, Box<dyn std::error::Error>> {
    let output = std::process::Command::new("launchctl")
        .arg("list")
        .output()?;

    if !output.status.success() {
        return Err("launchctl list failed".into());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut services = Vec::new();

    // Output format: PID\tStatus\tLabel
    // First line is header
    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            continue;
        }

        let pid_str = parts[0].trim();
        let exit_status = parts[1].trim();
        let label = parts[2].trim();

        if label.is_empty() {
            continue;
        }

        // Skip Apple/system internal services (com.apple.*, [system])
        if label.starts_with("com.apple.")
            || label.starts_with("[")
            || label.starts_with("com.openssh.")
        {
            continue;
        }

        let status = if pid_str != "-" {
            "running"
        } else if exit_status == "0" {
            "stopped"
        } else {
            "failed"
        };

        let is_agent = label.contains("vezha");

        // Extract a display name from the label
        let display_name = label
            .rsplit('.')
            .next()
            .unwrap_or(label)
            .to_string();

        services.push(ServiceInfo {
            name: label.to_string(),
            display_name,
            status: status.to_string(),
            enabled: true, // launchd services in `list` are loaded
            description: String::new(),
            is_agent,
        });
    }

    Ok(services)
}
