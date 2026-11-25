//! Keeps the host's own Remote Desktop service available for the RDP
//! bridge, and puts it back the way it was afterwards.
//!
//! If RDP is already enabled the guard changes nothing. If it is disabled
//! (the Windows default) the agent — which runs as SYSTEM — turns it on
//! for the lifetime of the bridge sessions and flips it back when the
//! last one ends. No firewall rule is ever added: the agent only talks to
//! 127.0.0.1, which the Windows firewall does not filter, so port 3389
//! stays closed to the network.
//!
//! Opt out with `rdp_auto_enable = false` in agent.toml.

use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

const TS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";
const TCP_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// (active guards, whether *we* flipped fDenyTSConnections and must undo it)
static STATE: Mutex<(usize, bool)> = Mutex::new((0, false));

pub struct HostGuard {
    port: u16,
}

impl HostGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn acquire() -> Result<HostGuard, String> {
        tokio::task::spawn_blocking(Self::acquire_blocking)
            .await
            .map_err(|e| e.to_string())?
    }

    fn acquire_blocking() -> Result<HostGuard, String> {
        let port = read_dword(TCP_KEY, "PortNumber").unwrap_or(3389) as u16;
        let denied = read_dword(TS_KEY, "fDenyTSConnections").unwrap_or(1) != 0;

        let mut st = STATE.lock().map_err(|_| "state poisoned".to_owned())?;
        if denied {
            let auto = crate::config::AgentConfig::load_default()
                .map(|c| c.rdp_auto_enable)
                .unwrap_or(true);
            if !auto {
                return Err(
                    "Remote Desktop is disabled on this host (rdp_auto_enable = false)".to_owned(),
                );
            }
            reg_set_dword("fDenyTSConnections", 0)
                .map_err(|e| format!("Could not enable Remote Desktop: {e}"))?;
            st.1 = true;
            tracing::info!(
                "RDP bridge: enabled Remote Desktop on the host (will restore afterwards)"
            );
        }
        st.0 += 1;
        drop(st);

        // The service is start-on-demand by default; make sure it runs and
        // is listening before the client connects.
        let _ = run("sc", &["start", "TermService"]);
        let up = (0..40).any(|_| {
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(250),
            )
            .is_ok()
            {
                true
            } else {
                std::thread::sleep(Duration::from_millis(250));
                false
            }
        });
        let guard = HostGuard { port };
        if !up {
            // Dropping `guard` restores the setting we just changed.
            return Err(format!("Remote Desktop is not listening on port {port}"));
        }
        Ok(guard)
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        let Ok(mut st) = STATE.lock() else { return };
        st.0 = st.0.saturating_sub(1);
        if st.0 == 0 && st.1 {
            st.1 = false;
            match reg_set_dword("fDenyTSConnections", 1) {
                Ok(()) => tracing::info!("RDP bridge: restored Remote Desktop to disabled"),
                Err(e) => {
                    tracing::warn!("RDP bridge: could not restore Remote Desktop setting: {e}")
                }
            }
        }
    }
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{} {}: {}",
            program,
            out.status,
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

/// `reg query KEY /v NAME` → the REG_DWORD value, if present.
fn read_dword(key: &str, name: &str) -> Option<u32> {
    let text = run("reg", &["query", key, "/v", name]).ok()?;
    let token = text
        .split_whitespace()
        .skip_while(|t| *t != "REG_DWORD")
        .nth(1)?;
    u32::from_str_radix(token.trim_start_matches("0x"), 16).ok()
}

fn reg_set_dword(name: &str, value: u32) -> Result<(), String> {
    run(
        "reg",
        &[
            "add",
            TS_KEY,
            "/v",
            name,
            "/t",
            "REG_DWORD",
            "/d",
            &value.to_string(),
            "/f",
        ],
    )
    .map(|_| ())
}
