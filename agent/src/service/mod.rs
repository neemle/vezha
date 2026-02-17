#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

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
