//! `ip_stick_mode` at the ingress (VEZHA-1): the decision and the pin of a server's address.
//!
//! `servers.ip_stick_mode` (default TRUE: the server may change its address, set per server by a
//! platform admin) and `servers.pinned_ip` (the address the hub last accepted the server from,
//! `NULL` or empty while none is known) are read by the ONE policy resolver
//! (`grpc_modes::resolve_server_policy`) that both the hello and the 30 s refresh of a live
//! stream use, so the two always agree:
//!
//! * the address that is judged is the effective client address of VEZHA-161 (the gRPC peer, or
//!   the forwarded address of a trusted proxy chain, `client_ip`), never the address the agent
//!   reports about itself;
//! * `ip_stick_mode = FALSE`, a pinned address that is an address, and an effective address that
//!   is a DIFFERENT one: the stream is told (and held to) `Ignore` with `IGNORE_REASON_IP_MISMATCH`;
//!   the licence assignment is not touched;
//! * anything else is no mismatch: the mode is TRUE, or no address is pinned yet, or the pinned
//!   text is not an address (never written by the hub), or no effective address could be
//!   resolved (nothing to compare; the geo logic has its own fail-closed rule for that).
//!
//! The pin ([`PIN_SQL`]) is written after the policy was decided, by the hello (once it was
//! admitted) and by every refresh: with the mode TRUE the effective address becomes the pinned
//! one whenever it differs (so a server that moved is pinned where it is, and an admin who turns
//! the mode back to TRUE re-accepts the new address at the next refresh or hello); with the mode
//! FALSE an address is pinned only when none is known yet (the first address seen is kept) and
//! is never replaced. The statement reads the mode itself, so a toggle between the decision and
//! the write cannot pin a refused address under FALSE.

use std::net::IpAddr;

/// The text form of an address as it is pinned and compared: the canonical one (an IPv4-mapped
/// IPv6 address is the IPv4 address).
pub(crate) fn pinned_text(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// True when `ip_stick_mode` is off, an address is pinned and the effective address is another
/// one. See the module text for what is NOT a mismatch.
pub(crate) fn is_mismatch(ip_stick_mode: bool, pinned: &str, effective: Option<IpAddr>) -> bool {
    if ip_stick_mode {
        return false;
    }
    let Some(effective) = effective else {
        return false;
    };
    let Some(pinned) = crate::client_ip::parse_address(pinned) else {
        return false;
    };
    pinned != effective.to_canonical()
}

/// The pin. `$1` server, `$2` the effective address text. It writes only when the row has to
/// change (so the 30 s refresh of a steady stream writes nothing).
pub(crate) const PIN_SQL: &str = "UPDATE servers SET pinned_ip = $2::text \
     WHERE id = $1 \
       AND ((ip_stick_mode AND pinned_ip IS DISTINCT FROM $2::text) \
            OR (NOT ip_stick_mode AND (pinned_ip IS NULL OR pinned_ip = '')))";

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().expect("an address"))
    }

    #[test]
    fn only_a_server_that_must_stick_and_is_elsewhere_mismatches() {
        // FALSE, pinned, another address: the mismatch
        assert!(is_mismatch(false, "203.0.113.50", ip("198.51.100.9")));
        // the same address: none
        assert!(!is_mismatch(false, "203.0.113.50", ip("203.0.113.50")));
        // TRUE: never
        assert!(!is_mismatch(true, "203.0.113.50", ip("198.51.100.9")));
        // no pinned address yet (NULL is read as '' by the policy statement)
        assert!(!is_mismatch(false, "", ip("198.51.100.9")));
        // a pinned text that is no address (never written by the hub): not a mismatch
        assert!(!is_mismatch(false, "not-an-address", ip("198.51.100.9")));
        assert!(!is_mismatch(
            false,
            "203.0.113.50, 198.51.100.9",
            ip("198.51.100.9")
        ));
        // no effective address: nothing to compare
        assert!(!is_mismatch(false, "203.0.113.50", None));
    }

    #[test]
    fn addresses_are_compared_as_addresses_not_as_text() {
        // IPv6: spelled differently, the same address
        assert!(!is_mismatch(
            false,
            "2001:db8::1",
            ip("2001:0db8:0000:0000:0000:0000:0000:0001")
        ));
        assert!(!is_mismatch(false, "2001:DB8::1", ip("2001:db8::1")));
        assert!(is_mismatch(false, "2001:db8::1", ip("2001:db8::2")));
        // an IPv4 address and its IPv4-mapped IPv6 form are the same address
        assert!(!is_mismatch(
            false,
            "203.0.113.50",
            ip("::ffff:203.0.113.50")
        ));
        assert!(!is_mismatch(
            false,
            "::ffff:203.0.113.50",
            ip("203.0.113.50")
        ));
        // an IPv4 address is not an IPv6 one
        assert!(is_mismatch(false, "203.0.113.50", ip("2001:db8::1")));
        // a pinned value with a port or brackets is read as the address (the proxy spellings)
        assert!(!is_mismatch(false, "[2001:db8::1]:443", ip("2001:db8::1")));
    }

    #[test]
    fn the_pinned_text_is_the_canonical_one() {
        assert_eq!(pinned_text("203.0.113.50".parse().unwrap()), "203.0.113.50");
        assert_eq!(
            pinned_text("::ffff:203.0.113.50".parse().unwrap()),
            "203.0.113.50"
        );
        assert_eq!(
            pinned_text("2001:0db8:0:0:0:0:0:1".parse().unwrap()),
            "2001:db8::1"
        );
    }
}
