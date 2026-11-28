//! An address as a proxy writes it, read as a value (VEZHA-209, moved here by VEZHA-34 D4 together with the IP-stick rules
//! that compare addresses). The only network types this crate may name are the value types of `core::net` (`IpAddr`,
//! `Ipv6Addr`, `SocketAddr`: parsing and comparing, no socket); `std::net` stays banned by
//! `scripts/ci/check-domain-deps.sh`, because that module also holds the sockets.

use core::net::{IpAddr, SocketAddr};

/// The longest entry of `X-Forwarded-For` (and the longest token [`parse_address`]) looks at, in bytes: nothing longer than
/// any address (padding included) is an address.
pub const MAX_ENTRY_LEN: usize = 64;

/// An address as a proxy writes it: `192.0.2.1`, `192.0.2.1:443`, `2001:db8::1`,
/// `[2001:db8::1]`, `[2001:db8::1]:443`, `::ffff:192.0.2.1` (the last as the IPv4 address).
/// Nothing else is an address: not a name, not a zone, not a list.
pub fn parse_address(token: &str) -> Option<IpAddr> {
    // The cap comes first: nothing longer than any address (padding included) is looked at.
    if token.len() > MAX_ENTRY_LEN {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Ok(socket) = token.parse::<SocketAddr>() {
        return Some(socket.ip().to_canonical());
    }
    let inner = token.strip_prefix('[')?.strip_suffix(']')?;
    inner
        .parse::<core::net::Ipv6Addr>()
        .ok()
        .map(|ip| IpAddr::V6(ip).to_canonical())
}
