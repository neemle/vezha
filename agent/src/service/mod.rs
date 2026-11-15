#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// Set once the process is running under the Windows Service Control
/// Manager. The updater uses it: a service is restarted by the SCM
/// failure actions, a foreground `run` has to relaunch itself.
#[cfg(target_os = "windows")]
pub static AS_SERVICE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Windows only: run under the Service Control Manager.
#[cfg(target_os = "windows")]
pub fn run_as_service() -> Result<(), Box<dyn std::error::Error>> {
    windows::run_as_service()?;
    Ok(())
}

pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    linux::install()?;
    #[cfg(target_os = "macos")]
    macos::install()?;
    #[cfg(target_os = "windows")]
    windows::install()?;
    Ok(())
}

pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    linux::uninstall()?;
    #[cfg(target_os = "macos")]
    macos::uninstall()?;
    #[cfg(target_os = "windows")]
    windows::uninstall()?;
    Ok(())
}
