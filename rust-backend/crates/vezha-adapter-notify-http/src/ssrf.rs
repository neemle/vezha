//! The address rules of the HTTP client (VEZHA-208 S7a): which addresses a notification may be sent to, and the checks of a URL
//! before any lookup. Pure: no network, no clock.
//!
//! A channel's destination is text a user typed, and the server follows it. Without a rule, a "webhook" is a way to make the
//! server call its own metadata service (`169.254.169.254`), a database on the private network, or an admin port on loopback. The
//! rules:
//!
//! * the scheme is `https` (the `http` scheme only under [`HttpPolicy::local_test`]);
//! * the URL holds no user name and no password (`https://trusted.example@evil.example/` is the classic spoof: the parsed host is
//!   what is checked, and a URL that has userinfo at all is refused);
//! * the host, once parsed, is checked in its parsed form: the `url` crate reads the decimal (`2130706433`), octal (`017700000001`),
//!   hexadecimal (`0x7f000001`) and short (`127.1`) spellings of an IPv4 address as the address they are, and the bracketed IPv6
//!   forms (mapped, compatible, NAT64, 6to4) are unpacked here, so every spelling of an address meets the same table;
//! * a NAME is resolved by [`crate::resolver::GuardedResolver`], which applies the same table to EVERY answer and refuses the host if ANY of
//!   them is refused (a name with one public and one private address is a rebinding probe), and the connection is made to the
//!   addresses that were checked (no second lookup);
//! * the table ([`classify_ip`]): loopback, unspecified, private (RFC 1918, unique-local), carrier-grade NAT, link-local (which holds
//!   the cloud metadata addresses), multicast, reserved and documentation ranges, and the IPv6 translation forms of any of them.
//!   An operator can re-allow PRIVATE ranges (self-hosted Mattermost, ntfy, Gotify on the internal network) with
//!   [`HttpPolicy::with_allowed_private_networks`]; loopback, link-local, the metadata addresses (also the ones inside a private range:
//!   `100.100.100.200`, `fd00:ec2::254`, and the Azure wire server `168.63.129.16`), multicast and the rest are never re-allowable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reqwest::Url;
use vezha_application::{ChannelError, ChannelErrorKind};

/// Why an address is refused: a fixed word each (the only thing an error text says about an address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockClass {
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// `0.0.0.0/8`, `::`.
    Unspecified,
    /// RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and the unique-local range `fc00::/7`: the operator may re-allow these.
    Private,
    /// `100.64.0.0/10` (carrier-grade NAT; the Alibaba metadata address inside it is [`BlockClass::Metadata`] and stays refused): the
    /// operator may re-allow the rest.
    CarrierGrade,
    /// `169.254.0.0/16` and `fe80::/10`: the cloud metadata services live here.
    LinkLocal,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// Documentation, benchmarking, the IANA special-purpose blocks, the reserved class E, the broadcast address, the deprecated
    /// IPv6 site-local range and the discard prefix.
    Reserved,
    /// A host NAME that is itself refused (`localhost`, the metadata host names).
    Name,
    /// A cloud metadata service whose address is NOT in a range that is refused anyway: the Alibaba one (`100.100.100.200`, inside the
    /// carrier-grade range), the AWS IPv6 one (`fd00:ec2::254`, inside unique-local) and the Azure wire server (`168.63.129.16`, a
    /// public address). Never re-allowable: an operator's list of private networks cannot reach them.
    Metadata,
}

impl BlockClass {
    /// The fixed word.
    pub fn as_str(self) -> &'static str {
        match self {
            BlockClass::Loopback => "loopback",
            BlockClass::Unspecified => "unspecified",
            BlockClass::Private => "private",
            BlockClass::CarrierGrade => "carrier_grade_nat",
            BlockClass::LinkLocal => "link_local",
            BlockClass::Multicast => "multicast",
            BlockClass::Reserved => "reserved",
            BlockClass::Name => "name",
            BlockClass::Metadata => "metadata",
        }
    }

    /// Whether an operator's allow-list of private networks can re-allow an address of this class.
    fn re_allowable(self) -> bool {
        matches!(self, BlockClass::Private | BlockClass::CarrierGrade)
    }
}

/// An IP network (`10.0.0.0/8`), for the operator's allow-list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `a.b.c.d/n` or `x::y/n` (the prefix is required).
    pub fn parse(text: &str) -> Option<Cidr> {
        let (addr, prefix) = text.split_once('/')?;
        let addr: IpAddr = addr.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Cidr { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask32(self.prefix);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask128(self.prefix);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

/// What the client may do. [`HttpPolicy::strict`] is the production value.
#[derive(Clone, Debug)]
pub struct HttpPolicy {
    local_test: bool,
    allowed_private: Vec<Cidr>,
    max_response_bytes: usize,
    max_request_bytes: usize,
}

impl HttpPolicy {
    /// https only, no private, loopback, link-local or metadata address, a response of at most 64 KiB, a request of at most 256 KiB.
    pub fn strict() -> Self {
        HttpPolicy {
            local_test: false,
            allowed_private: Vec::new(),
            max_response_bytes: 64 * 1024,
            max_request_bytes: 256 * 1024,
        }
    }

    /// The explicit LOCAL-TEST override: the `http` scheme and loopback addresses are allowed (the stub servers of the tests listen
    /// there). Nothing else is widened: a private, link-local or metadata address is still refused. Only tests build this; the
    /// dependency guard (`scripts/ci/check-adapter-notify-http-deps.sh`) fails a use of it outside this crate's tests.
    pub fn local_test() -> Self {
        HttpPolicy {
            local_test: true,
            ..Self::strict()
        }
    }

    /// This policy that also allows the PRIVATE addresses inside `networks` (self-hosted chat or push servers on the internal
    /// network). Loopback, link-local (the metadata services), multicast and reserved addresses stay refused whatever the list says.
    pub fn with_allowed_private_networks(mut self, networks: Vec<Cidr>) -> Self {
        self.allowed_private = networks;
        self
    }

    /// This policy with a different cap on the size of a response.
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub(crate) fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub(crate) fn max_request_bytes(&self) -> usize {
        self.max_request_bytes
    }

    pub(crate) fn is_local_test(&self) -> bool {
        self.local_test
    }

    /// Whether `ip` may be connected to, and why not.
    pub(crate) fn check_ip(&self, ip: IpAddr) -> Result<(), BlockClass> {
        let Some(class) = classify_ip(ip) else {
            return Ok(());
        };
        if class == BlockClass::Loopback && self.local_test {
            return Ok(());
        }
        if class.re_allowable()
            && self
                .allowed_private
                .iter()
                .any(|net| net.contains(unmap(ip)))
        {
            return Ok(());
        }
        Err(class)
    }
}

/// The IPv4 address inside an IPv4-mapped IPv6 address, else the address itself.
fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some((v4, _)) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// The class of an address, or `None` for a globally routable unicast address.
pub fn classify_ip(ip: IpAddr) -> Option<BlockClass> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<BlockClass> {
    let n = u32::from(ip);
    let in_net = |net: [u8; 4], prefix: u8| {
        let mask = mask32(prefix);
        n & mask == u32::from(Ipv4Addr::from(net)) & mask
    };
    // most specific first
    if n == u32::MAX {
        return Some(BlockClass::Reserved); // the limited broadcast address
    }
    // the metadata services that are not inside a range refused below as such: 100.100.100.200 (Alibaba, in the carrier-grade range
    // an operator may re-allow) and 168.63.129.16 (the Azure wire server, a public address)
    if n == u32::from(Ipv4Addr::from([100, 100, 100, 200]))
        || n == u32::from(Ipv4Addr::from([168, 63, 129, 16]))
    {
        return Some(BlockClass::Metadata);
    }
    if in_net([127, 0, 0, 0], 8) {
        return Some(BlockClass::Loopback);
    }
    if in_net([0, 0, 0, 0], 8) {
        return Some(BlockClass::Unspecified);
    }
    if in_net([10, 0, 0, 0], 8) || in_net([172, 16, 0, 0], 12) || in_net([192, 168, 0, 0], 16) {
        return Some(BlockClass::Private);
    }
    if in_net([100, 64, 0, 0], 10) {
        return Some(BlockClass::CarrierGrade);
    }
    if in_net([169, 254, 0, 0], 16) {
        return Some(BlockClass::LinkLocal);
    }
    if in_net([224, 0, 0, 0], 4) {
        return Some(BlockClass::Multicast);
    }
    if in_net([240, 0, 0, 0], 4)
        || in_net([192, 0, 0, 0], 24) // IETF protocol assignments (holds the Oracle metadata address 192.0.0.192)
        || in_net([192, 0, 2, 0], 24)
        || in_net([192, 88, 99, 0], 24)
        || in_net([198, 18, 0, 0], 15)
        || in_net([198, 51, 100, 0], 24)
        || in_net([203, 0, 113, 0], 24)
    {
        return Some(BlockClass::Reserved);
    }
    None
}

/// The IPv4 address an IPv6 address carries and the form it carries it in, for the three forms that route to an IPv4 host: the
/// mapped form `::ffff:a.b.c.d`, the deprecated compatible form `::a.b.c.d`, and NAT64 `64:ff9b::/96`.
fn embedded_v4(ip: Ipv6Addr) -> Option<(Ipv4Addr, &'static str)> {
    let s = ip.segments();
    let tail = Ipv4Addr::new(
        (s[6] >> 8) as u8,
        (s[6] & 0xff) as u8,
        (s[7] >> 8) as u8,
        (s[7] & 0xff) as u8,
    );
    if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        return Some((tail, "mapped"));
    }
    // the IPv4-translated form `::ffff:0:a.b.c.d` (SIIT, RFC 2765): a translator turns it into that IPv4 address
    if s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
        return Some((tail, "translated"));
    }
    if s[..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1) {
        return Some((tail, "compatible"));
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some((tail, "nat64"));
    }
    None
}

fn classify_v6(ip: Ipv6Addr) -> Option<BlockClass> {
    if ip.is_unspecified() {
        return Some(BlockClass::Unspecified);
    }
    if ip.is_loopback() {
        return Some(BlockClass::Loopback);
    }
    if let Some((v4, _)) = embedded_v4(ip) {
        // a translation of an IPv4 address is that address: a public one stays reachable, a refused one stays refused
        return classify_v4(v4);
    }
    let s = ip.segments();
    // 6to4 (2002::/16) carries the IPv4 address in bits 16..48
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        return classify_v4(v4);
    }
    // Teredo (2001::/32) tunnels to an address the server cannot vouch for
    if s[0] == 0x2001 && s[1] == 0 {
        return Some(BlockClass::Reserved);
    }
    // the local-use NAT64 prefix 64:ff9b:1::/48
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1 {
        return Some(BlockClass::Reserved);
    }
    // the discard prefix 100::/64
    if s[0] == 0x0100 && s[1..4] == [0, 0, 0] {
        return Some(BlockClass::Reserved);
    }
    // documentation 2001:db8::/32, ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28
    if s[0] == 0x2001 && (s[1] == 0x0db8 || (s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020)
    {
        return Some(BlockClass::Reserved);
    }
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return Some(BlockClass::Metadata); // the AWS IPv6 metadata address: inside unique-local, never re-allowable
    }
    if s[0] & 0xfe00 == 0xfc00 {
        return Some(BlockClass::Private); // unique-local fc00::/7
    }
    if s[0] & 0xffc0 == 0xfe80 {
        return Some(BlockClass::LinkLocal);
    }
    if s[0] & 0xffc0 == 0xfec0 {
        return Some(BlockClass::Reserved); // deprecated site-local
    }
    if s[0] & 0xff00 == 0xff00 {
        return Some(BlockClass::Multicast);
    }
    None
}

/// Names that are refused as they stand (before any lookup): they mean "this machine" or "the cloud's metadata service" whatever
/// they resolve to on the machine that asks.
fn refused_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "instance-data"
        || host == "instance-data.ec2.internal"
}

/// The checks of a URL that need no lookup. `what` names the config field for the error text.
pub(crate) fn check_url(url: &Url, policy: &HttpPolicy, what: &str) -> Result<(), ChannelError> {
    match url.scheme() {
        "https" => {}
        "http" if policy.is_local_test() => {}
        _ => {
            return Err(ChannelError::new(
                ChannelErrorKind::Blocked,
                format!("{what}: the scheme must be https"),
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ChannelError::new(
            ChannelErrorKind::Blocked,
            format!("{what}: a URL with user information is refused"),
        ));
    }
    if url.port() == Some(0) {
        return Err(ChannelError::new(
            ChannelErrorKind::Blocked,
            format!("{what}: port 0"),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(ChannelError::new(
            ChannelErrorKind::InvalidConfig,
            format!("{what}: no host"),
        ));
    };
    // `host_str` is the parsed host: an IPv4 address in any spelling is dotted decimal here, an IPv6 address is bracketed
    if let Some(ip) = literal_ip(host) {
        return policy.check_ip(ip).map_err(|class| refused(what, class));
    }
    if refused_name(host)
        && !(policy.is_local_test() && (host == "localhost" || host.ends_with(".localhost")))
    {
        return Err(refused(what, BlockClass::Name));
    }
    Ok(())
}

/// The address a parsed host IS, when it is an address (`127.0.0.1`, `[::1]`), else `None` (a name).
fn literal_ip(host: &str) -> Option<IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().ok()
}

fn refused(what: &str, class: BlockClass) -> ChannelError {
    ChannelError::new(
        ChannelErrorKind::Blocked,
        format!("{what}: the address is refused ({})", class.as_str()),
    )
}
