//! Who is calling: the client address of an HTTP request (VEZHA-209).
//!
//! The address is recorded in the audit log (`audit_log.ip`: the terminal open rows, the
//! integrity and forensic writes, the incident acknowledgement) and is the key of the
//! per-address login, register and refresh throttle. It used to be the FIRST entry of
//! `X-Forwarded-For`, else `X-Real-IP`, as sent: the left end of that header is what the
//! CLIENT wrote, so a caller could put anything there (8000 characters were stored in
//! `audit_log.ip`), forge the audited address, and rotate the value to get a fresh throttle
//! bucket on every request.
//!
//! The rule now:
//!
//! * `TRUSTED_PROXY_COUNT` (default 0) is the number of reverse proxies between the internet
//!   and this process, each of which appends the address it received the request from to
//!   `X-Forwarded-For`.
//! * With 0 the headers are never read: the address is the TCP peer.
//! * With N >= 1 the address is the Nth entry from the RIGHT of `X-Forwarded-For`: every
//!   entry to its left was written by something that is not ours. When the header has fewer
//!   than N entries, or that entry is not an address, the peer is used.
//! * Every candidate is parsed as an [`IpAddr`] (a port and the brackets of an IPv6 literal
//!   are accepted and dropped; an IPv4-mapped IPv6 address becomes the IPv4 address) and is
//!   stored in its canonical text form (at most 45 characters). Nothing else is ever stored:
//!   when no address can be had the audit column is NULL and the throttle does not apply.
//! * `X-Real-IP` is not read at all: a client can send it as easily as the other.
//! * The login throttle keys an IPv6 address on its /64 prefix ([`throttle_key`]): one client
//!   holds a whole /64, so a per-address key could be dodged by taking a new address for every
//!   request. The audit log keeps the full address.
//!
//! The decision is made ONCE per request by [`stamp_client_ip`], a layer on the whole router
//! that knows the peer (`ConnectInfo`, which the server setup provides) and the count. It
//! strips any `x-vezha-client-ip` header the caller sent and, when an address was resolved,
//! sets that internal header to it; [`extract_client_ip`] reads only that header, so the
//! handlers keep their signatures and cannot be handed a forged value.
//!
//! The count is a trust statement about the DEPLOYMENT: with N >= 1 the peer is assumed to
//! be a proxy that appended the entry, so the backend port must be reachable only through
//! that proxy (the production stack publishes no port of the services, see `stack/DEPLOY.md`).
//! With the count left at 0 behind a proxy every client has the proxy's address: one
//! throttle bucket for all of them and the proxy in every audit row. That is why a header
//! that arrives while the count is 0 is logged (rate limited): it means the setting is
//! probably missing.
//!
//! A second rule lives here for the one place where the address decides ACCESS (VEZHA-161: the
//! geo blocks of the agent ingress): [`TrustedProxies`]. It is a set of networks
//! (`TRUSTED_PROXY_CIDRS`, default loopback + RFC 1918 + IPv6 unique-local) and not a hop count:
//! the address is the TCP peer, or, when the peer is inside the set, the right-most
//! `X-Forwarded-For` entry that is not inside it. It shares the parsing of the entries
//! ([`parse_address`], the bounded right-to-left walk) with the count rule above and, like it,
//! never reads anything the client says of itself (`agent_public_ip` is not an input).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use tracing::warn;

use crate::log_gate::IntervalGate;

/// Most proxy hops the setting accepts; also how many entries of `X-Forwarded-For` are ever
/// looked at (counted from the right).
pub(crate) const MAX_TRUSTED_PROXY_COUNT: usize = 16;

/// Longest entry of `X-Forwarded-For` that can be an address: an IPv6 literal in brackets
/// with a port is 47 characters. Anything longer is not one and is not parsed.
const MAX_ENTRY_LEN: usize = 64;

/// The internal header that carries the resolved address from [`stamp_client_ip`] to
/// [`extract_client_ip`]. Callers cannot set it: the layer removes theirs.
pub(crate) const RESOLVED_HEADER: &str = "x-vezha-client-ip";

/// The internal header that tells the handlers the caller cannot be told apart from the others
/// (a proxy shared by everyone is the TCP peer; BERSERK run 2 fix batch, F1): its value is the
/// fixed word of the [`IndistinctPeer`] reason. Absent when the caller is distinct. Callers cannot
/// set it: the layer removes theirs.
pub(crate) const INDISTINCT_HEADER: &str = "x-vezha-client-indistinct";

/// The proxy header; its entries are read from the right.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// At most one warning per this long about a header that is ignored.
const IGNORED_HEADER_WARN_INTERVAL: Duration = Duration::from_secs(600);

/// Why a caller cannot be told apart from the others (see [`ClientIpPolicy::limit_key`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IndistinctPeer {
    /// `TRUSTED_PROXY_COUNT` is 0 and the call carries `X-Forwarded-For`: a proxy is in front.
    ForwardedHeaderWithoutTrust,
    /// `TRUSTED_PROXY_COUNT` is N >= 1 and the Nth entry from the right cannot be found.
    ClientEntryNotFound,
    /// No address at all.
    NoAddress,
}

impl IndistinctPeer {
    /// A fixed word for a log line.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            IndistinctPeer::ForwardedHeaderWithoutTrust => "forwarded-header-without-trust",
            IndistinctPeer::ClientEntryNotFound => "client-entry-not-found",
            IndistinctPeer::NoAddress => "no-address",
        }
    }
}

/// The trust decision of one running process: how many proxies stand in front of it, and the
/// memory of the last warnings (the setting looks missing; a request has no peer).
pub(crate) struct ClientIpPolicy {
    trusted_proxy_count: usize,
    ignored_header_gate: IntervalGate,
    no_peer_gate: IntervalGate,
    indistinct_peer_gate: IntervalGate,
    warnings_logged: AtomicUsize,
    no_peer_warnings_logged: AtomicUsize,
    indistinct_peer_warnings_logged: AtomicUsize,
}

impl ClientIpPolicy {
    pub(crate) fn new(trusted_proxy_count: usize) -> Self {
        Self {
            trusted_proxy_count,
            ignored_header_gate: IntervalGate::new(IGNORED_HEADER_WARN_INTERVAL),
            no_peer_gate: IntervalGate::new(IGNORED_HEADER_WARN_INTERVAL),
            indistinct_peer_gate: IntervalGate::new(IGNORED_HEADER_WARN_INTERVAL),
            warnings_logged: AtomicUsize::new(0),
            no_peer_warnings_logged: AtomicUsize::new(0),
            indistinct_peer_warnings_logged: AtomicUsize::new(0),
        }
    }

    /// The key of a PER-PEER FAILURE LIMIT (the enrolment codes, VEZHA-230) for a request that
    /// arrived from `peer` with `headers`, or `None` when this caller cannot be told apart from
    /// the others and the limit must not be applied to it.
    ///
    /// The key is [`throttle_key`] of the resolved address (an IPv6 caller is its /64). It is
    /// `None` when
    ///
    /// * there is no address at all (the server was not given the peer), or
    /// * `TRUSTED_PROXY_COUNT` is 0 and the request carries `X-Forwarded-For`: a proxy is
    ///   evidently in front of this process, the TCP peer is that proxy and every caller shares
    ///   its address. A shared bucket would let ONE attacker use up the allowance of everybody
    ///   (a limit that turns one locked code into every enrolment refused), so the limit is
    ///   skipped (the per-code cooldown still applies) and, rate limited, logged: the fix is to
    ///   set the count. The cost: on a deployment that really is direct, a caller that adds an
    ///   `X-Forwarded-For` header of its own is not limited per peer either, or
    /// * `TRUSTED_PROXY_COUNT` is N >= 1 and the Nth entry from the right of `X-Forwarded-For`
    ///   cannot be found (QA: the TCP peer is then the proxy, never a client; no fallback to it).
    pub(crate) fn failure_limit_key(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        now: Instant,
    ) -> Option<String> {
        match self.limit_key(headers, peer) {
            Ok(key) => Some(key),
            Err(IndistinctPeer::NoAddress) => None,
            Err(reason) => {
                if self.indistinct_peer_gate.due(now).is_some() {
                    let occurrence = self
                        .indistinct_peer_warnings_logged
                        .fetch_add(1, Ordering::Relaxed)
                        + 1;
                    match reason {
                        IndistinctPeer::ForwardedHeaderWithoutTrust => {
                            warn!(occurrence, "{INDISTINCT_PEER_WARNING}")
                        }
                        _ => warn!(occurrence, "{UNRESOLVED_PEER_WARNING}"),
                    }
                }
                None
            }
        }
    }

    /// The decision behind [`Self::failure_limit_key`], without the logging (which is the
    /// caller's, each limit has its own words): the key of a per-peer limit, or why this caller
    /// cannot be told apart from the others (the enrolment limit of VEZHA-230 and the ingress
    /// stream limits of VEZHA-170 share it, so both mean the same peer).
    pub(crate) fn limit_key(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<String, IndistinctPeer> {
        if self.trusted_proxy_count == 0 && headers.contains_key(FORWARDED_FOR) {
            return Err(IndistinctPeer::ForwardedHeaderWithoutTrust);
        }
        if self.trusted_proxy_count >= 1 {
            // A trusted proxy stands in front: the client is the entry it wrote, nothing else.
            // When that entry cannot be found (no header, fewer entries than the count, not an
            // address: a count higher than the real number of hops, or a call that did not pass
            // the proxy) the TCP peer is the PROXY, the same for every caller, and keying on it
            // would make one bucket for everybody (VEZHA-230 QA). Skip the limit, say so.
            return forwarded_for_hop(headers, self.trusted_proxy_count)
                .map(|ip| throttle_key(&ip.to_string()))
                .ok_or(IndistinctPeer::ClientEntryNotFound);
        }
        self.resolve(headers, peer)
            .map(|ip| throttle_key(&ip.to_string()))
            .ok_or(IndistinctPeer::NoAddress)
    }

    /// How many times the indistinct-peer warning was logged by this policy.
    #[cfg(test)]
    pub(crate) fn indistinct_peer_warnings_logged(&self) -> usize {
        self.indistinct_peer_warnings_logged.load(Ordering::Relaxed)
    }

    pub(crate) fn trusted_proxy_count(&self) -> usize {
        self.trusted_proxy_count
    }

    /// The address of the caller of a request that arrived from `peer` with `headers`
    /// (see the module comment for the rule).
    pub(crate) fn resolve(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
        let peer = peer.map(|ip| ip.to_canonical());
        if self.trusted_proxy_count == 0 {
            return peer;
        }
        forwarded_for_hop(headers, self.trusted_proxy_count).or(peer)
    }

    /// Is a warning due now that a forwarded header was seen while no proxy is trusted?
    /// True at most once per [`IGNORED_HEADER_WARN_INTERVAL`] (and for the first one at once).
    pub(crate) fn warning_due(&self, now: Instant) -> bool {
        self.ignored_header_gate.due(now).is_some()
    }

    /// Is a warning due now that a request reached the layer with no peer address?
    /// Same interval, its own memory.
    pub(crate) fn no_peer_warning_due(&self, now: Instant) -> bool {
        self.no_peer_gate.due(now).is_some()
    }

    /// Logs (rate limited) that a request had no peer address. A served connection always has
    /// one, so this means the server is not served with connect info (a regression of
    /// `run_business_api`): every audit row would carry NULL and the login throttle would not
    /// apply, which is the fail-open that this warning makes visible.
    fn warn_if_no_peer(&self, now: Instant) {
        if self.no_peer_warning_due(now) {
            let occurrence = self.no_peer_warnings_logged.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(occurrence, "{NO_PEER_WARNING}");
        }
    }

    /// How many times the no-peer warning was logged by this policy.
    #[cfg(test)]
    pub(crate) fn no_peer_warnings_logged(&self) -> usize {
        self.no_peer_warnings_logged.load(Ordering::Relaxed)
    }

    /// Logs (rate limited) that a forwarded header is being ignored because the count is 0.
    fn warn_if_header_ignored(&self, headers: &HeaderMap, now: Instant) {
        if self.trusted_proxy_count != 0 || !headers.contains_key(FORWARDED_FOR) {
            return;
        }
        if self.warning_due(now) {
            let occurrence = self.warnings_logged.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(occurrence, "{IGNORED_HEADER_WARNING}");
        }
    }

    /// How many times the ignored-header warning was logged by this policy.
    #[cfg(test)]
    pub(crate) fn warnings_logged(&self) -> usize {
        self.warnings_logged.load(Ordering::Relaxed)
    }
}

/// The text of the warning that a forwarded header is ignored. Never carries the caller's text.
pub(crate) const IGNORED_HEADER_WARNING: &str = "a request carries X-Forwarded-For but \
    TRUSTED_PROXY_COUNT is 0, so the header is ignored and the TCP peer is the client address; \
    behind a reverse proxy every client then shares the proxy's address in the audit log and in \
    the login rate limit: set TRUSTED_PROXY_COUNT to the number of proxy hops \
    (stack/DEPLOY.md). Logged at most once every 10 minutes";

/// The text of the warning that a request had no peer address. Never carries the caller's text.
pub(crate) const NO_PEER_WARNING: &str = "a request reached the client-address layer with no \
    peer address (the server must be served with connect info): the audit address of such a \
    request is NULL and the login rate limit does not apply to it. Logged at most once every \
    10 minutes";

/// The text of the warning that the per-peer failure limit of the enrolment codes is skipped
/// because the callers cannot be told apart. Never carries the caller's text.
pub(crate) const INDISTINCT_PEER_WARNING: &str = "an enrolment request carries X-Forwarded-For \
    but TRUSTED_PROXY_COUNT is 0 (unset): the TCP peer is a reverse proxy and every caller shares \
    its address, so the per-peer limit on wrong enrolment codes is NOT applied (only the per-code \
    cooldown protects the codes): set TRUSTED_PROXY_COUNT on the enrollment service to the number \
    of proxy hops (stack/DEPLOY.md). Logged at most once every 10 minutes";

/// The text of the warning that the per-peer failure limit is skipped because
/// `TRUSTED_PROXY_COUNT` is set but the client entry of `X-Forwarded-For` could not be found.
/// Never carries the caller's text.
pub(crate) const UNRESOLVED_PEER_WARNING: &str = "an enrolment request has no usable client entry \
    in X-Forwarded-For for TRUSTED_PROXY_COUNT (missing header, fewer entries than the count, or \
    not an address): the TCP peer is the proxy and is shared by every caller, so the per-peer limit \
    on wrong enrolment codes is NOT applied to this request (only the per-code cooldown protects \
    the codes). Check that TRUSTED_PROXY_COUNT equals the number of proxy hops (stack/DEPLOY.md). \
    Logged at most once every 10 minutes";

/// The text logged at start when PRODUCTION is set and `TRUSTED_PROXY_COUNT` is 0.
pub(crate) const PRODUCTION_WITHOUT_PROXY_COUNT_WARNING: &str = "PRODUCTION is set and \
    TRUSTED_PROXY_COUNT is 0 (unset): the TCP peer is the client address. If a reverse proxy \
    stands in front of this process, every client shares the proxy's address: ONE login, \
    register or refresh per 5 seconds for all of them, and the proxy in every audit row. Set \
    TRUSTED_PROXY_COUNT to the number of proxy hops (stack/DEPLOY.md); leave it 0 only when \
    clients connect to this process directly";

/// The advice to log at start, when the setting is probably missing: PRODUCTION is set and the
/// count is 0. It cannot be known here whether a proxy is in front, so this is a warning and not
/// a refusal to start: refusing would take down every existing deployment that does not set the
/// count (the single-host compose file publishes the backend directly and is right with 0).
pub(crate) fn startup_advice(production: bool, trusted_proxy_count: usize) -> Option<&'static str> {
    (production && trusted_proxy_count == 0).then_some(PRODUCTION_WITHOUT_PROXY_COUNT_WARNING)
}

/// The key of the login, register and refresh throttle for a stamped address (the canonical
/// text that [`extract_client_ip`] returns). An IPv4 address is its own key. An IPv6 client
/// normally holds a whole /64 (or more), so it could take a new address for every request and
/// never meet its own bucket: the key of an IPv6 address is its /64 prefix. The audit log keeps
/// the full address; only the throttle is coarser.
pub(crate) fn throttle_key(address: &str) -> String {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            format!("{}/64", std::net::Ipv6Addr::from(octets))
        }
        _ => address.to_string(),
    }
}

/// The bucket a request without a resolved address is counted in: every such request shares it
/// (VEZHA-64 (5): the login throttle fails CLOSED, a caller that cannot be told apart is not
/// exempt). The sibling of [`throttle_key`]: the two are the only keys the throttle uses.
pub(crate) const UNKNOWN_THROTTLE_KEY: &str = "unknown";

/// The value of `TRUSTED_PROXY_COUNT`: unset or blank is 0; otherwise a whole number from 0 to
/// [`MAX_TRUSTED_PROXY_COUNT`]. Anything else is an error: a typo that silently became 0 (or a
/// huge hop count) would change who is trusted without anyone noticing.
pub(crate) fn parse_trusted_proxy_count(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(0);
    };
    match raw.parse::<usize>() {
        Ok(count) if count <= MAX_TRUSTED_PROXY_COUNT => Ok(count),
        _ => Err(format!(
            "TRUSTED_PROXY_COUNT must be a whole number from 0 to {MAX_TRUSTED_PROXY_COUNT} (the number of \
             reverse proxies in front of the backend), got {raw:?}"
        )),
    }
}

/// An address as a proxy writes it: `192.0.2.1`, `192.0.2.1:443`, `2001:db8::1`,
/// `[2001:db8::1]`, `[2001:db8::1]:443`, `::ffff:192.0.2.1` (the last as the IPv4 address).
/// Nothing else is an address: not a name, not a zone, not a list.
pub(crate) fn parse_address(token: &str) -> Option<IpAddr> {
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
        .parse::<std::net::Ipv6Addr>()
        .ok()
        .map(|ip| IpAddr::V6(ip).to_canonical())
}

/// The `from_right`th entry (1 = the last) of `X-Forwarded-For`, counted across all the
/// header lines of the request, parsed as an address. `None` when the header has fewer
/// entries or that entry is not an address. Only the last `from_right` entries are ever
/// touched, so the cost is bounded whatever the caller sent.
fn forwarded_for_hop(headers: &HeaderMap, from_right: usize) -> Option<IpAddr> {
    if from_right == 0 || from_right > MAX_TRUSTED_PROXY_COUNT {
        return None;
    }
    forwarded_entries_from_right(headers)
        .nth(from_right - 1)
        .and_then(entry_address)
}

/// The entries of `X-Forwarded-For` from the right (the last written first), across all the
/// header lines of the request, each as the raw bytes between two commas. The line is split on
/// its BYTES, not through `to_str`: a byte outside plain ASCII anywhere in the line (the caller
/// may write one in an entry LEFT of the proxy's own) makes `to_str` fail for the whole line,
/// which would throw away the entry the proxy appended and hand the request the proxy's own
/// address (VEZHA-209 QA). Only an entry that is looked at has to be text. Lazy: a caller that
/// stops early never touches the rest.
fn forwarded_entries_from_right(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(FORWARDED_FOR)
        .iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|byte| *byte == b','))
}

/// An entry of `X-Forwarded-For` as an address: `None` when it is longer than any address can
/// be, is not text, or is not an address.
fn entry_address(entry: &[u8]) -> Option<IpAddr> {
    if entry.len() > MAX_ENTRY_LEN {
        return None;
    }
    std::str::from_utf8(entry).ok().and_then(parse_address)
}

/// Most entries of `X-Forwarded-For` (from the right) that [`TrustedProxies::client_address`]
/// reads before it gives up: a chain longer than this is not a chain of our proxies.
pub(crate) const MAX_FORWARDED_ENTRIES: usize = 32;

/// The environment variable of [`TrustedProxies`] (VEZHA-161).
pub(crate) const TRUSTED_PROXY_CIDRS_KEY: &str = "TRUSTED_PROXY_CIDRS";

/// What [`TrustedProxies`] trusts when the variable is unset or blank: loopback, the RFC 1918
/// private ranges and the IPv6 unique-local range, which is what a reverse proxy inside the
/// stack presents to the backend.
pub(crate) const DEFAULT_TRUSTED_PROXY_CIDRS: &str =
    "127.0.0.0/8, ::1/128, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7";

/// One network: an address and the number of leading bits that count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
            None => (text, None),
        };
        let network = address
            .parse::<IpAddr>()
            .map_err(|_| format!("{text:?} is not an address or a network (a.b.c.d/n, x::/n)"))?
            .to_canonical();
        let width: u8 = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(prefix) => {
                let prefix = prefix
                    .parse::<u8>()
                    .ok()
                    .filter(|prefix| *prefix <= width)
                    .ok_or_else(|| {
                        format!("{text:?}: the prefix must be a whole number from 1 to {width}")
                    })?;
                // VEZHA-161 TL review (F3): a /0 trusts every address of its family, so every
                // peer would be a proxy and the left-most entry (client-controlled) would decide.
                // A single address is /32 or /128 and stays valid.
                if prefix == 0 {
                    return Err(format!(
                        "{text:?}: a prefix of 0 would trust every address and let any caller choose \
                         its own address; name the proxies (a single address is /{width})"
                    ));
                }
                prefix
            }
        };
        Ok(Self { network, prefix })
    }

    /// Is every address of this network inside `outer`?
    fn within(&self, outer: &Cidr) -> bool {
        outer.prefix <= self.prefix && outer.contains(self.network)
    }

    fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => masked_equal(
                u128::from(u32::from(network)),
                u128::from(u32::from(address)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                masked_equal(u128::from(network), u128::from(address), 128, self.prefix)
            }
            _ => false,
        }
    }
}

/// Do the first `prefix` bits of two `width`-bit numbers agree?
fn masked_equal(a: u128, b: u128, width: u8, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(width - prefix);
    (a >> shift) == (b >> shift)
}

/// The reverse proxies whose `X-Forwarded-For` this process believes (`TRUSTED_PROXY_CIDRS`,
/// VEZHA-161), and the rule that finds the client behind them. The address of a client that
/// decides an ACCESS question (the geo blocks of the agent ingress) is never one the client
/// says of itself: it is the TCP peer, or, when the peer is itself one of these proxies, the
/// right-most entry of `X-Forwarded-For` that is NOT one of these proxies (every entry to its
/// right was written by our own proxies, every entry to its left by whoever the client says).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrustedProxies {
    networks: Vec<Cidr>,
}

impl Default for TrustedProxies {
    fn default() -> Self {
        Self::parse(DEFAULT_TRUSTED_PROXY_CIDRS).expect("the built-in default set parses")
    }
}

impl TrustedProxies {
    /// A comma separated list of addresses and networks. `none` (alone) trusts no proxy: the TCP
    /// peer is always the client. Anything that is not a list of those is an error: a typo that
    /// silently trusted nothing (or everything) would change who decides an access question.
    pub(crate) fn parse(list: &str) -> Result<Self, String> {
        let list = list.trim();
        if list.eq_ignore_ascii_case("none") {
            return Ok(Self {
                networks: Vec::new(),
            });
        }
        let mut networks = Vec::new();
        for item in list.split(',') {
            if item.trim().is_empty() {
                return Err(format!(
                    "{TRUSTED_PROXY_CIDRS_KEY} has an empty item in {list:?}"
                ));
            }
            networks.push(
                Cidr::parse(item).map_err(|why| format!("{TRUSTED_PROXY_CIDRS_KEY}: {why}"))?,
            );
        }
        Ok(Self { networks })
    }

    /// The value of `TRUSTED_PROXY_CIDRS`: unset or blank is the default set.
    pub(crate) fn from_env_value(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Ok(Self::default()),
            Some(list) => Self::parse(list),
        }
    }

    /// Is `address` one of the trusted proxies?
    pub(crate) fn trusts(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }

    /// How many networks are trusted (for the line logged at start).
    pub(crate) fn len(&self) -> usize {
        self.networks.len()
    }

    /// The configured networks that are NOT entirely inside the default private set (loopback,
    /// RFC 1918, unique-local), as text. An operator who trusts a public proxy has opted into
    /// believing its `X-Forwarded-For`, and should see that once at start (VEZHA-161 TL review,
    /// F3).
    pub(crate) fn networks_outside_the_private_set(&self) -> Vec<String> {
        let private = Self::default();
        self.networks
            .iter()
            .filter(|network| !private.networks.iter().any(|inner| network.within(inner)))
            .map(|network| format!("{}/{}", network.network, network.prefix))
            .collect()
    }

    /// The line logged once at start when `TRUSTED_PROXY_CIDRS` names networks outside the
    /// default private set; `None` when there is nothing to say.
    pub(crate) fn public_networks_warning(&self) -> Option<String> {
        let outside = self.networks_outside_the_private_set();
        if outside.is_empty() {
            return None;
        }
        Some(format!(
            "{TRUSTED_PROXY_CIDRS_KEY} trusts networks outside the private ranges ({}): the \
             X-Forwarded-For written by those addresses is believed when the agent ingress places a \
             hello for its geo checks. Any caller from them can choose the address it is judged by",
            outside.join(", ")
        ))
    }

    /// The client behind a request that arrived from `peer` with `headers`:
    ///
    /// * no peer: no address (`None`);
    /// * a peer that is not trusted is the client; its `X-Forwarded-For` is ignored;
    /// * a trusted peer: the entries are read from the right, the first one that is not trusted
    ///   is the client. When every entry is trusted (a client inside the private ranges behind a
    ///   proxy) the left-most one is. With no entry the peer is the client. An entry that is
    ///   not an address, or a chain longer than [`MAX_FORWARDED_ENTRIES`] with no client in it,
    ///   gives `None`: the proxy is not the client, so it is not guessed.
    pub(crate) fn client_address(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Option<IpAddr> {
        let peer = peer?.to_canonical();
        if !self.trusts(peer) {
            return Some(peer);
        }
        let mut leftmost = None;
        for (seen, entry) in forwarded_entries_from_right(headers).enumerate() {
            if seen == MAX_FORWARDED_ENTRIES {
                return None;
            }
            let address = entry_address(entry)?;
            if !self.trusts(address) {
                return Some(address);
            }
            leftmost = Some(address);
        }
        Some(leftmost.unwrap_or(peer))
    }
}

/// The line logged once at start when `TRUSTED_PROXY_COUNT` is more than 1 and
/// `TRUSTED_PROXY_CIDRS` is unset (VEZHA-161 TL review, F4): the per-peer limits count that many
/// hops from the right of `X-Forwarded-For`, but the geo check of a hello judges the right-most
/// entry that is not in the default private set, which is another entry as soon as one of the
/// proxies of the chain has a public address. `None` when there is nothing to say.
pub(crate) fn proxy_chain_warning(
    trusted_proxy_count: usize,
    cidrs_raw: Option<&str>,
) -> Option<String> {
    let unset = cidrs_raw.map(str::trim).is_none_or(str::is_empty);
    if trusted_proxy_count > 1 && unset {
        return Some(format!(
            "TRUSTED_PROXY_COUNT is {trusted_proxy_count} and {TRUSTED_PROXY_CIDRS_KEY} is unset: the \
             per-peer limits count {trusted_proxy_count} hops from the right of X-Forwarded-For, \
             but the geo check of a hello judges the right-most entry outside the default private \
             ranges (loopback, RFC 1918, unique-local). If a proxy of the chain has a public \
             address, set {TRUSTED_PROXY_CIDRS_KEY} to the proxies' addresses"
        ));
    }
    None
}

/// The address the layer resolved for this request, as the canonical text stored in the audit
/// log and used as the throttle key; `None` when there is none (or the header was tampered
/// with after the layer, which only a bug could do).
pub(crate) fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(RESOLVED_HEADER)?.to_str().ok()?;
    let ip = value.parse::<IpAddr>().ok()?;
    Some(ip.to_canonical().to_string())
}

/// Why the caller of a request cannot be told apart from the others, as the layer stamped it;
/// `None` when it can (or when the request has no address at all, which is not a proxy: see
/// [`stamp_client_ip`]). The limiters that would otherwise count every caller of a shared proxy
/// in ONE bucket (the cookie routes of the auth limiter) skip the limit on `Some`.
pub(crate) fn indistinct_peer(headers: &HeaderMap) -> Option<IndistinctPeer> {
    match headers.get(INDISTINCT_HEADER)?.to_str().ok()? {
        "forwarded-header-without-trust" => Some(IndistinctPeer::ForwardedHeaderWithoutTrust),
        "client-entry-not-found" => Some(IndistinctPeer::ClientEntryNotFound),
        _ => None,
    }
}

/// The layer that decides the client address once per request (see the module comment).
///
/// It also stamps [`INDISTINCT_HEADER`] with the verdict of [`ClientIpPolicy::limit_key`] when
/// the caller cannot be told apart because a proxy is in front: `TRUSTED_PROXY_COUNT` is 0 and the
/// call carries `X-Forwarded-For`, or the count is N >= 1 and the client entry is missing while
/// there IS a TCP peer (the proxy). A request with no peer and no entry has no address at all
/// (it did not come over a socket): that is the limiters' shared `unknown` bucket, not a proxy.
pub(crate) async fn stamp_client_ip(
    State(policy): State<Arc<ClientIpPolicy>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let name = HeaderName::from_static(RESOLVED_HEADER);
    request.headers_mut().remove(&name);
    request.headers_mut().remove(INDISTINCT_HEADER);
    let now = Instant::now();
    if peer.is_none() {
        policy.warn_if_no_peer(now);
    }
    policy.warn_if_header_ignored(request.headers(), now);
    if let Some(ip) = policy.resolve(request.headers(), peer)
        && let Ok(value) = HeaderValue::from_str(&ip.to_string())
    {
        request.headers_mut().insert(name, value);
    }
    match policy.limit_key(request.headers(), peer) {
        Err(reason @ IndistinctPeer::ForwardedHeaderWithoutTrust) => {
            request
                .headers_mut()
                .insert(INDISTINCT_HEADER, HeaderValue::from_static(reason.as_str()));
        }
        Err(reason @ IndistinctPeer::ClientEntryNotFound) if peer.is_some() => {
            request
                .headers_mut()
                .insert(INDISTINCT_HEADER, HeaderValue::from_static(reason.as_str()));
        }
        _ => {}
    }
    next.run(request).await
}
