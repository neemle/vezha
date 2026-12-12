use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

use crate::config::AgentConfig;

/// Must stay in sync with `upgrade.rs` (`net stop/start VezhaAgent`,
/// `sc qc VezhaAgent`).
const SERVICE_NAME: &str = "VezhaAgent";

// ---------------------------------------------------------------------------
// Install / uninstall
// ---------------------------------------------------------------------------

/// `%ProgramFiles%\Vezha\vezha-agent.exe`. The service runs as SYSTEM, so
/// the binary must live somewhere only administrators can write —
/// running it from Downloads or a user profile would let any local user
/// swap the exe and get SYSTEM. It is also the path the auto-updater
/// replaces in place.
fn installed_exe_path() -> std::path::PathBuf {
    std::env::var_os("ProgramFiles")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"))
        .join("Vezha")
        .join("vezha-agent.exe")
}

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let running_exe = std::env::current_exe()?;
    let installed = installed_exe_path();

    // The service runs as LocalSystem, whose profile is not the
    // interactive user's — move config + certificates to ProgramData.
    migrate_config_to_program_data()?;

    // Re-install is idempotent: drop any previous registration. The
    // pre-fix installs registered `vezha-agent run`, which never speaks
    // the service protocol, so Windows killed it ~30 s after start.
    let _ = Command::new("sc").args(["stop", SERVICE_NAME]).status();
    let _ = Command::new("sc").args(["delete", SERVICE_NAME]).status();
    std::thread::sleep(Duration::from_secs(2));

    // Copy ourselves into Program Files (skip when already running from
    // there, e.g. re-running `install` from the installed copy). The
    // service was just stopped, so the destination is not locked.
    if !same_file(&running_exe, &installed) {
        if let Some(dir) = installed.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Leftover from a previous auto-update.
        let _ = std::fs::remove_file(installed.with_extension("old"));
        std::fs::copy(&running_exe, &installed).map_err(|e| {
            format!(
                "Cannot copy agent to {} ({e}). Run from an elevated prompt.",
                installed.display()
            )
        })?;
        tracing::info!("Installed agent binary to {}", installed.display());
    }
    let exe_str = installed.to_string_lossy().to_string();

    // `service` (not `run`) makes the binary register with the Service
    // Control Manager. Args are passed separately so sc.exe sees
    // `binPath=` and its value as distinct tokens.
    let status = Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &format!("\"{}\" service", exe_str),
            "start=",
            "auto",
            "DisplayName=",
            "Vezha Agent",
        ])
        .status()?;
    if !status.success() {
        return Err("Failed to create Windows service (run from an elevated prompt)".into());
    }

    let _ = Command::new("sc")
        .args(["description", SERVICE_NAME, "Vezha Server Monitoring Agent"])
        .status();

    // Restart on crash / non-zero exit: 5 s, 5 s, then 30 s; reset the
    // failure counter after a day. `failureflag 1` also applies the
    // actions when the process exits with a non-zero code (e.g. a
    // config error) rather than only on a hard crash.
    let _ = Command::new("sc")
        .args([
            "failure",
            SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/5000/restart/5000/restart/30000",
        ])
        .status();
    let _ = Command::new("sc")
        .args(["failureflag", SERVICE_NAME, "1"])
        .status();

    let status = Command::new("sc").args(["start", SERVICE_NAME]).status()?;
    if !status.success() {
        return Err("Service created but failed to start; see agent.log in %ProgramData%\\Vezha".into());
    }

    tracing::info!("Installed and started Windows service: {}", SERVICE_NAME);
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    let _ = Command::new("sc").args(["stop", SERVICE_NAME]).status();
    Command::new("sc").args(["delete", SERVICE_NAME]).status()?;

    tracing::info!("Uninstalled Windows service: {}", SERVICE_NAME);
    Ok(())
}

/// Copy `%APPDATA%\Vezha\*` (written by `join` / `reconnect` in the
/// admin's own session) into `%ProgramData%\Vezha` and restrict the
/// directory to SYSTEM + Administrators, since it holds the agent's
/// private key. No-op when there is nothing to migrate.
fn migrate_config_to_program_data() -> Result<(), Box<dyn std::error::Error>> {
    let src = AgentConfig::legacy_user_dir();
    let dst = AgentConfig::program_data_dir();

    if src.join("agent.toml").exists() {
        std::fs::create_dir_all(&dst)?;
        copy_dir(&src, &dst)?;
        tracing::info!("Migrated agent config from {:?} to {:?}", src, dst);
    } else if !dst.join("agent.toml").exists() {
        return Err(format!(
            "No agent config found in {:?} or {:?}. Run `vezha-agent join` (or `reconnect`) first.",
            src, dst
        )
        .into());
    }

    // Best-effort ACL lockdown; (OI)(CI) so new files inherit it.
    let _ = Command::new("icacls")
        .arg(&dst)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",   // SYSTEM
            "*S-1-5-32-544:(OI)(CI)F", // Administrators
        ])
        .status();
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            std::fs::create_dir_all(&target)?;
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Service runtime (`vezha-agent service`, launched by the SCM)
// ---------------------------------------------------------------------------

define_windows_service!(ffi_service_main, service_main);

/// Hand the process to the Service Control Manager. Blocks until the
/// service has stopped. Fails immediately (error 1063) if the binary
/// was started from a console instead of by the SCM.
pub fn run_as_service() -> Result<(), windows_service::Error> {
    super::AS_SERVICE.store(true, std::sync::atomic::Ordering::Relaxed);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

enum Event {
    Stop,
    AgentExited(Result<(), String>),
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!("Service runtime failed: {}", e);
    }
}

fn status(
    state: ServiceState,
    accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel::<Event>();

    let handler_tx = tx.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = handler_tx.send(Event::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;

    handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        Duration::from_secs(10),
    ))?;

    // The agent has its own runtime on its own thread so the SCM
    // callback thread stays free to answer control requests.
    let agent_tx = tx;
    std::thread::Builder::new()
        .name("vezha-agent".to_string())
        .spawn(move || {
            // the agent's runtime: its stopping threads give their allocator heap back
            // (VEZHA-26 E-VIEW-5; this is the runtime the capture loops run on)
            let result = crate::thread_heap::multi_thread_builder()
                .build()
                .map_err(|e| e.to_string())
                .and_then(|rt| {
                    rt.block_on(crate::run_agent(None))
                        .map_err(|e| e.to_string())
                });
            let _ = agent_tx.send(Event::AgentExited(result));
        })?;

    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
        0,
        Duration::default(),
    ))?;

    // Block until the SCM asks us to stop or the agent dies.
    let exit_code = match rx.recv() {
        Ok(Event::Stop) | Err(_) => {
            tracing::info!("Stop requested by Service Control Manager");
            crate::integrity::request_shutdown();
            ServiceExitCode::Win32(0)
        }
        Ok(Event::AgentExited(res)) => {
            // Non-zero exit lets the SCM failure actions restart us.
            match res {
                Ok(()) => tracing::error!("Agent loop ended unexpectedly"),
                Err(e) => tracing::error!("Agent loop failed: {}", e),
            }
            ServiceExitCode::ServiceSpecific(1)
        }
    };

    handle.set_service_status(status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        Duration::from_secs(5),
    ))?;
    // The agent thread is detached; it dies with the process once the
    // dispatcher returns.
    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
        Duration::default(),
    ))?;
    Ok(())
}
