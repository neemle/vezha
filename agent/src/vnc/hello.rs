//! The capability hello of a VNC session (VEZHA-26 E-VIEW).
//!
//! The viewer has to know, before it draws anything, what this agent can show: its own desktop
//! (the legacy capture loop sends raw JPEG frames) and/or a Windows sign-in over the loopback RDP
//! bridge. Until now it guessed from the first frame it received, and guessed wrong for the agent
//! of a user session on Windows (VEZHA-208 E2E, finding 1: "too old" for a current agent). The
//! agent knows, so it says so.
//!
//! # Wire (in-band, no proto change)
//!
//! viewer to agent: `{"type":"vnc_probe","v":1}` (an `Input` message, sent when its socket opens and
//! again a few times until answered: the first one can reach the agent before the session is
//! registered). Anything else about the message is ignored.
//!
//! agent to viewer: `[0x03] + JSON` (a status, like the bridge's own):
//!
//! ```json
//! {"type":"vnc_hello","v":1,"capture":"legacy","rdp_bridge":"available","agent_version":"0.8.36","os":"windows"}
//! ```
//!
//! * `capture`: `legacy` = this machine has a screen the agent can capture and the session streams
//!   it as raw JPEG frames (first byte 0xFF); `none` = it has not (a Windows service in session 0),
//!   so the session shows nothing until a login opens the bridge.
//! * `rdp_bridge`: `available` = a Windows login (`rdp_login`) is understood; `unavailable` = this
//!   build has no bridge (every platform but Windows).
//! * `agent_version`, `os`: informational (`CARGO_PKG_VERSION`, `std::env::consts::OS`).
//!
//! Why a probe and not a message at the start of every session: a viewer deployed before this
//! change draws every non-empty message of a legacy session as a JPEG, so an unsolicited hello
//! would be a decode error on every old viewer. Only a viewer that knows the hello asks for it.
//! An agent from before the hello ignores the probe (an unknown input type), and a viewer that
//! gets no answer falls back to what it did before.

use serde_json::{json, Value};

/// `type` of the viewer's probe.
pub(crate) const PROBE_TYPE: &str = "vnc_probe";
/// `type` of the agent's answer.
pub(crate) const HELLO_TYPE: &str = "vnc_hello";
/// Version of the hello's fields (additive: a new field does not move it).
pub(crate) const HELLO_VERSION: u32 = 1;
/// The tag of a status frame (`rdp.rs` `TAG_STATUS`).
const TAG_STATUS: u8 = 0x03;
/// A probe is a few dozen bytes; anything bigger is not one and is not parsed.
const MAX_PROBE_BYTES: usize = 256;

/// What a session of this agent can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Capabilities {
    /// The legacy capture loop runs on this machine (a screen to capture).
    pub capture: bool,
    /// A `rdp_login` is understood (the RDP bridge is in this build).
    pub rdp_bridge: bool,
}

/// Whether `data` is the viewer's capability probe.
pub(crate) fn is_probe(data: &[u8]) -> bool {
    if data.first() != Some(&b'{') || data.len() > MAX_PROBE_BYTES {
        return false;
    }
    match serde_json::from_slice::<Value>(data) {
        Ok(v) => v.get("type").and_then(Value::as_str) == Some(PROBE_TYPE),
        Err(_) => false,
    }
}

/// The hello of an agent with `caps`, as the frame that goes to the viewer: `[0x03] + JSON`.
pub(crate) fn hello_frame(caps: Capabilities) -> Vec<u8> {
    let mut frame = vec![TAG_STATUS];
    frame.extend_from_slice(
        json!({
            "type": HELLO_TYPE,
            "v": HELLO_VERSION,
            "capture": if caps.capture { "legacy" } else { "none" },
            "rdp_bridge": if caps.rdp_bridge { "available" } else { "unavailable" },
            "agent_version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
        })
        .to_string()
        .as_bytes(),
    );
    frame
}
