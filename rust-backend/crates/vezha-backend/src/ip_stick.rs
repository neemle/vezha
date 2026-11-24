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
//!
//! VEZHA-1 TL review:
//!
//! * F3: an address the policy ignored for GEO BLOCKING is never pinned, in either mode
//!   ([`pin_wanted`]): a blocked address must not become the address a server is held to. The
//!   other ignore reasons do pin (see `rust-backend/TESTING.md`, section VEZHA-1).
//! * F5: the policy statement already read the pin and the mode, so the write is skipped when
//!   nothing can change ([`pin_wanted`] is exactly the SQL's own condition on that reading).
//!   The SQL stays the race-safe authority when it does run.
//! * F7: the write returns the pin that stands afterwards ([`PIN_SQL`] `RETURNING`, or
//!   [`READ_PIN_SQL`] when the row was not changed because another hello won), and the hello
//!   re-decides the mode with it ([`mismatch_after_pin`]): of two hellos that race on a server
//!   with the mode FALSE and no pin, only the first address is Active.

use std::net::IpAddr;

use crate::proto::v1 as grpc;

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
/// change (so the 30 s refresh of a steady stream writes nothing), and returns the pin and the
/// mode of the row it wrote (no row: nothing was written, [`READ_PIN_SQL`] says what stands).
pub(crate) const PIN_SQL: &str = "UPDATE servers SET pinned_ip = $2::text \
     WHERE id = $1 \
       AND ((ip_stick_mode AND pinned_ip IS DISTINCT FROM $2::text) \
            OR (NOT ip_stick_mode AND (pinned_ip IS NULL OR pinned_ip = ''))) \
     RETURNING COALESCE(pinned_ip, '') AS pinned_ip, ip_stick_mode";

/// What stands in the row after a pin that wrote nothing: another hello got there first, or the
/// mode changed since the policy was read. A statement of its own, so its snapshot is taken after
/// the winner's commit (the [`PIN_SQL`] that lost waited for it).
pub(crate) const READ_PIN_SQL: &str =
    "SELECT COALESCE(pinned_ip, '') AS pinned_ip, ip_stick_mode FROM servers WHERE id = $1";

/// The pin and the mode of a server row as the pin step saw them (the authority after the write).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinState {
    pub(crate) pinned_ip: String,
    pub(crate) ip_stick_mode: bool,
}

/// True when the pin step has something to do for a policy that was read with `ip_stick_mode`
/// and `stored_pin` (the row's pin, `''` for `NULL`) and ignored for `ignore_reasons`: the SQL's
/// own condition applied to what the policy statement already read (F5), minus the addresses
/// that must never be pinned (F3: GEO BLOCKED).
///
/// The other ignore reasons pin. A paused server or one whose licence ended is admitted and
/// authenticated like any other (the address is the agent's real one, and the pin records where
/// the server was first seen, which an admin who later unpauses it relies on); an IP_MISMATCH
/// stream has the mode FALSE and a pin, so the SQL would not write for it anyway. A geo block is
/// the one reason that says the ADDRESS is unwelcome: pinning it would let a blocked address
/// become the one the server is held to (mode FALSE, first address kept) and show up as the
/// server's address in the admin list.
pub(crate) fn pin_wanted(
    ip_stick_mode: bool,
    stored_pin: &str,
    effective: IpAddr,
    ignore_reasons: &[i32],
) -> bool {
    if ignore_reasons.contains(&(grpc::IgnoreReason::GeoBlocked as i32)) {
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
pub(crate) fn mismatch_after_pin(state: &PinState, effective: Option<IpAddr>) -> bool {
    is_mismatch(state.ip_stick_mode, &state.pinned_ip, effective)
}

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

    const GEO: i32 = grpc::IgnoreReason::GeoBlocked as i32;
    const PAUSED: i32 = grpc::IgnoreReason::PlatformPaused as i32;
    const LICENCE: i32 = grpc::IgnoreReason::LicenseExpired as i32;
    const MISMATCH: i32 = grpc::IgnoreReason::IpMismatch as i32;

    fn addr(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// F5: no round trip when nothing can change; the rule is the SQL's own condition.
    #[test]
    fn the_pin_is_written_only_when_the_row_would_change() {
        // mode TRUE: only when the canonical text differs from the stored pin
        assert!(!pin_wanted(true, "203.0.113.50", addr("203.0.113.50"), &[]));
        assert!(pin_wanted(true, "203.0.113.50", addr("198.51.100.9"), &[]));
        assert!(pin_wanted(true, "", addr("198.51.100.9"), &[]));
        // the canonical text is what is compared (an IPv4-mapped address is the IPv4 one)
        assert!(!pin_wanted(
            true,
            "203.0.113.50",
            addr("::ffff:203.0.113.50"),
            &[]
        ));
        assert!(!pin_wanted(true, "2001:db8::1", addr("2001:0db8::1"), &[]));
        // mode FALSE: only while no pin is known, never to replace one
        assert!(pin_wanted(false, "", addr("198.51.100.9"), &[]));
        assert!(!pin_wanted(
            false,
            "203.0.113.50",
            addr("198.51.100.9"),
            &[]
        ));
        assert!(!pin_wanted(
            false,
            "203.0.113.50",
            addr("203.0.113.50"),
            &[]
        ));
        // a pin that is no address is still a pin (the SQL does not replace it either)
        assert!(!pin_wanted(false, "junk", addr("198.51.100.9"), &[]));
    }

    /// F3: a geo-blocked address is never pinned, whatever the mode and the pin; the other
    /// reasons do not stop the pin.
    #[test]
    fn a_geo_blocked_address_is_never_pinned_the_other_reasons_pin() {
        for mode in [true, false] {
            for stored in ["", "203.0.113.50"] {
                let a = addr("198.51.100.9");
                let base = pin_wanted(mode, stored, a, &[]);
                assert!(
                    !pin_wanted(mode, stored, a, &[GEO]),
                    "mode {mode} pin {stored:?}: GeoBlocked"
                );
                assert!(
                    !pin_wanted(mode, stored, a, &[LICENCE, GEO]),
                    "GeoBlocked among others, mode {mode} pin {stored:?}"
                );
                for other in [[PAUSED], [LICENCE], [MISMATCH]] {
                    assert_eq!(
                        pin_wanted(mode, stored, a, &other),
                        base,
                        "{other:?} does not change the decision, mode {mode} pin {stored:?}"
                    );
                }
            }
        }
        assert!(pin_wanted(
            false,
            "",
            addr("198.51.100.9"),
            &[PAUSED, LICENCE]
        ));
    }

    /// F7: what the loser of a race is told once it knows the winner's pin.
    #[test]
    fn the_hello_re_decides_against_what_stands_after_the_pin() {
        let state = |pinned: &str, mode| PinState {
            pinned_ip: pinned.to_string(),
            ip_stick_mode: mode,
        };
        // the winner's address stands, the loser is elsewhere
        assert!(mismatch_after_pin(
            &state("203.0.113.50", false),
            Some(addr("198.51.100.9"))
        ));
        // the winner itself, or a server that may move: no mismatch
        assert!(!mismatch_after_pin(
            &state("203.0.113.50", false),
            Some(addr("203.0.113.50"))
        ));
        assert!(!mismatch_after_pin(
            &state("203.0.113.50", true),
            Some(addr("198.51.100.9"))
        ));
        // nothing stands (the write was refused for no pin to read): nothing to compare
        assert!(!mismatch_after_pin(
            &state("", false),
            Some(addr("198.51.100.9"))
        ));
    }

    #[test]
    fn the_pin_statement_returns_what_stands_and_the_read_asks_the_same() {
        assert!(PIN_SQL.contains("RETURNING COALESCE(pinned_ip, '') AS pinned_ip, ip_stick_mode"));
        assert!(READ_PIN_SQL.contains("COALESCE(pinned_ip, '') AS pinned_ip, ip_stick_mode"));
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
