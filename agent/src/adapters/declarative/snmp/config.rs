//! What the OPERATOR says about an SNMP target (VEZHA-208 S4b): the `snmp = { .. }` key of a
//! `[collectors.<id>]` table, the target address, and the community string, which is a SECRET.
//!
//! ```toml
//! [collectors.sw1]
//! definition = "snmp_if_mib"
//! enabled = true
//! target = "192.168.1.2"                  # an IP address, optionally :port (default 161); IPv6 as [::1]:161
//! interval_secs = 30
//! snmp = { community_file = "/etc/vezha/secrets/sw1.community", min_interval_secs = 10 }
//! ```
//!
//! A definition (and so a signed pack) carries the SHAPE only: OIDs, names, units, kinds, label
//! mappings. The target and the community come from here and nowhere else: no definition field, no
//! pack, no command of the backend names one. The community is the PATH of a file the agent reads at
//! every run (so a rotated community is picked up), refused unless its mode and owner are the agent's
//! own (the rule of S2 QA F-9: not readable by the group or others, owned by root or the agent's
//! user), judged on the OPEN file so a swap of the path between a check and the read is no way round.
//! The text read is held in a [`Community`], whose `Debug` shows nothing, which is zeroed when it is
//! dropped, and which is never put in a log line, an error, a label or a metric (a canary test in
//! `security_tests.rs` of this module plants one and reads every output).
//!
//! The target is an IP address, not a name: there is no resolver in the SNMP source (a hung resolver
//! held a worker for 10 s in S2 QA F-8, and a name is one more thing an attacker of the DNS could
//! choose). Loopback and private addresses are the NORMAL case, so there is no SSRF block here; what
//! is refused is the address that is not ONE host: unspecified (0.0.0.0, ::), the limited broadcast
//! (255.255.255.255), any multicast address, "this network" (0.0.0.0/8), and port 0. The datagrams of
//! a collector go to this address and no other, and only a datagram from it is read.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::Deserialize;

use super::transport::SnmpError;
use crate::adapters::declarative::net;

pub const DEFAULT_PORT: u16 = 161;
/// The longest community the codec sends.
pub const MAX_COMMUNITY_BYTES: usize = super::message::MAX_COMMUNITY_BYTES;
/// The smallest interval per target unless the operator says otherwise.
pub const DEFAULT_MIN_INTERVAL_SECS: u64 = 10;
pub const MAX_FILE_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpBinding {
    /// Absolute path of the file that holds the community string (one line).
    pub community_file: String,
    /// The shortest time between two runs against this target; a run that comes sooner is not sent.
    /// 1 to 86400, default 10.
    #[serde(default)]
    pub min_interval_secs: Option<u64>,
}

impl SnmpBinding {
    pub fn min_interval_secs(&self) -> u64 {
        self.min_interval_secs.unwrap_or(DEFAULT_MIN_INTERVAL_SECS)
    }

    pub fn check(&self) -> Result<(), String> {
        if !std::path::Path::new(&self.community_file).is_absolute() {
            return Err("snmp.community_file must be an absolute path".into());
        }
        if self.community_file.len() > 1024 || self.community_file.chars().any(char::is_control) {
            return Err("snmp.community_file is not a usable path".into());
        }
        if !(1..=86_400).contains(&self.min_interval_secs()) {
            return Err("snmp.min_interval_secs must be 1..=86400".into());
        }
        Ok(())
    }
}

/// `ip`, `ip:port`, `[ipv6]` or `[ipv6]:port`. Never a host name.
pub fn parse_target(text: &str) -> Result<SocketAddr, String> {
    const REFUSED: &str = "target is not an address one host answers on (an IP address, optionally :port; not 0.0.0.0, a broadcast or multicast address, or port 0)";
    let text = text.trim();
    if text.is_empty() || text.len() > 64 {
        return Err("target of an snmp collector is an IP address (and optionally :port)".into());
    }
    let addr: SocketAddr = if let Ok(a) = text.parse::<SocketAddr>() {
        a
    } else if let Ok(ip) = text.parse::<IpAddr>() {
        SocketAddr::new(ip, DEFAULT_PORT)
    } else if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        let ip: std::net::Ipv6Addr = inner.parse().map_err(|_| {
            "target of an snmp collector is an IP address (and optionally :port), not a name"
                .to_string()
        })?;
        SocketAddr::new(IpAddr::V6(ip), DEFAULT_PORT)
    } else {
        return Err(
            "target of an snmp collector is an IP address (and optionally :port), not a name"
                .into(),
        );
    };
    if addr.port() == 0 || !is_single_host(addr.ip()) {
        return Err(REFUSED.into());
    }
    // an IPv4-mapped IPv6 address is sent to as the IPv4 address it is (one socket family, one source check)
    Ok(SocketAddr::new(canonical(addr.ip()), addr.port()))
}

/// An address that names one host: not unspecified, not broadcast, not multicast, not 0.0.0.0/8.
pub fn is_single_host(ip: IpAddr) -> bool {
    let ip = canonical(ip);
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4 != Ipv4Addr::BROADCAST && v4.octets()[0] != 0,
        IpAddr::V6(_) => true,
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the IPv4 address it is.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Two socket addresses are the same endpoint: the same IP (an IPv4-mapped IPv6 form counts as its
/// IPv4 address) and the same port.
pub fn same_endpoint(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && canonical(a.ip()) == canonical(b.ip())
}

/// The community string. Not `Clone`, no `Display`, a `Debug` that shows nothing, zeroed on drop.
pub struct Community(Vec<u8>);

impl Community {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Community, SnmpError> {
        if bytes.is_empty()
            || bytes.len() > MAX_COMMUNITY_BYTES
            || bytes.iter().any(|b| b.is_ascii_control())
        {
            return Err(SnmpError("auth"));
        }
        Ok(Community(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Community {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Community(<not shown>)")
    }
}

impl Drop for Community {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&self.0);
    }
}

/// Read the community from its file: at most 4 KiB read, one line (a trailing line end is dropped),
/// 1 to 255 octets without control characters. `auth` on any failure, `auth_mode` for a file the group
/// or others can read or write, `auth_owner` for one owned by neither root nor the agent's user (Unix;
/// on Windows access is an ACL, which is not read, as for every credential file of the engine).
pub fn read_community(path: &str) -> Result<Community, SnmpError> {
    let file = net::open_regular_file(path).ok_or(SnmpError("auth"))?;
    check_private(&file)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SnmpError("auth"))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(SnmpError("auth"));
    }
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(SnmpError("auth"));
    }
    Community::from_bytes(bytes)
}

#[cfg(unix)]
fn check_private(file: &std::fs::File) -> Result<(), SnmpError> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(|_| SnmpError("auth"))?;
    if meta.mode() & 0o077 != 0 {
        return Err(SnmpError("auth_mode"));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != me {
        return Err(SnmpError("auth_owner"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_file: &std::fs::File) -> Result<(), SnmpError> {
    Ok(())
}
