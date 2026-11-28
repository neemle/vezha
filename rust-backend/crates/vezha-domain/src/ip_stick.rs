//! `ip_stick_mode` at the ingress (VEZHA-1), the pure rules: the decision and the pin of a server's address (moved here by
//! VEZHA-34 D4; the statements that write and read the pin and the call sites in the hello and the 30 s refresh stay in
//! `ip_stick.rs` of the backend, whose module text tells the whole story).
//!
//! The rules, in short: `servers.ip_stick_mode = FALSE`, a pinned address that is an address, and an effective address that is
//! a DIFFERENT one is a mismatch ([`is_mismatch`]); anything else is none (the mode is TRUE, or no address is pinned yet, or the
//! pinned text is not an address, or no effective address could be resolved). The pin is wanted ([`pin_wanted`]) exactly when
//! the SQL of the pin step would change the row, and never for an address that was ignored for GEO BLOCKING (VEZHA-1 TL review,
//! F3). After the pin step the hello re-decides against what STANDS ([`mismatch_after_pin`], F7).
//!
//! Addresses are `core::net::IpAddr` values (the same type as `std::net::IpAddr`); nothing here opens a socket.

use core::net::IpAddr;

use crate::client_address::parse_address;

/// The text form of an address as it is pinned and compared: the canonical one (an IPv4-mapped
/// IPv6 address is the IPv4 address).
pub fn pinned_text(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// True when `ip_stick_mode` is off, an address is pinned and the effective address is another
/// one. See the module text for what is NOT a mismatch.
pub fn is_mismatch(ip_stick_mode: bool, pinned: &str, effective: Option<IpAddr>) -> bool {
    if ip_stick_mode {
        return false;
    }
    let Some(effective) = effective else {
        return false;
    };
    let Some(pinned) = parse_address(pinned) else {
        return false;
    };
    pinned != effective.to_canonical()
}

/// The pin and the mode of a server row as the pin step saw them (the authority after the write).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinState {
    pub pinned_ip: String,
    pub ip_stick_mode: bool,
}

/// True when the pin step has something to do for a policy that was read with `ip_stick_mode`
/// and `stored_pin` (the row's pin, `''` for `NULL`) and whose ignore reasons did (`geo_blocked`) or did not include GEO
/// BLOCKED: the SQL's own condition applied to what the policy statement already read (F5), minus the addresses
/// that must never be pinned (F3: GEO BLOCKED).
///
/// The other ignore reasons pin. A paused server or one whose licence ended is admitted and
/// authenticated like any other (the address is the agent's real one, and the pin records where
/// the server was first seen, which an admin who later unpauses it relies on); an IP_MISMATCH
/// stream has the mode FALSE and a pin, so the SQL would not write for it anyway. A geo block is
/// the one reason that says the ADDRESS is unwelcome: pinning it would let a blocked address
/// become the one the server is held to (mode FALSE, first address kept) and show up as the
/// server's address in the admin list.
///
/// (The backend's `ip_stick::pin_wanted` reads `geo_blocked` out of the proto ignore reasons, which this crate does not
/// know, and calls this.)
pub fn pin_wanted(
    ip_stick_mode: bool,
    stored_pin: &str,
    effective: IpAddr,
    geo_blocked: bool,
) -> bool {
    if geo_blocked {
        return false;
    }
    if ip_stick_mode {
        stored_pin != pinned_text(effective)
    } else {
        stored_pin.is_empty()
    }
}

/// F7: after the pin step, is the address a mismatch against what STANDS (the pin of the row
/// and its mode after the write)? A hello that decided Active on the pin it read may have lost
/// the race for the first pin: this says so, with the same rule as the policy statement.
pub fn mismatch_after_pin(state: &PinState, effective: Option<IpAddr>) -> bool {
    is_mismatch(state.ip_stick_mode, &state.pinned_ip, effective)
}
