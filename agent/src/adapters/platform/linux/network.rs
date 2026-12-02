//! The network files of the breadth (VEZHA-208 S1b): the packet counters of `/proc/net/dev`, the TCP
//! states of `/proc/net/tcp` and `tcp6`, the socket counts of `/proc/net/sockstat` and `sockstat6`,
//! the protocol counters of `/proc/net/snmp` and the link speed of `/sys/class/net`.
//!
//! `/proc/net/tcp` can be megabytes on a busy host, so it is read line by line as bytes (no
//! allocation per line, no UTF-8 requirement) and only the state column is looked at; it is read at
//! most [`TCP_LINE_LIMIT`] lines deep.

use std::io::BufRead;
use std::path::Path;

use super::text::{parse_u64, read_line};
use crate::ports::platform::{NetCounters, NetLink, SnmpCounters, SocketStats, TcpStates};

/// The most lines of `/proc/net/tcp` (and of `tcp6`) one reading looks at. A host with more
/// connections than this has its states counted on the first lines only; the bound keeps one reading
/// at a few hundred milliseconds of CPU whatever the table holds.
pub(super) const TCP_LINE_LIMIT: usize = 1_000_000;

/// The kernel has TCP, UDP, UDPLITE, RAW and FRAG, each with a `6` form: ten. A file with more is not
/// the kernel's.
pub(super) const MAX_SOCKET_PROTOCOLS: usize = 16;

/// `/proc/net/dev`: `iface: rx_bytes rx_packets rx_errs rx_drop rx_fifo rx_frame rx_compressed
/// rx_multicast tx_bytes tx_packets tx_errs tx_drop ...`. The two header lines have no counters and are
/// skipped, and so is a line with fewer than 12 numbers or one with a field that is not a number.
pub(super) fn parse_net_dev(text: &str) -> Vec<NetCounters> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, counters)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let numbers: Vec<Option<u64>> = counters.split_whitespace().map(parse_u64).collect();
        if numbers.len() < 12 {
            continue;
        }
        let at = |i: usize| numbers[i];
        let (Some(rx_packets), Some(rx_errors), Some(rx_drops)) = (at(1), at(2), at(3)) else {
            continue;
        };
        let (Some(tx_packets), Some(tx_errors), Some(tx_drops)) = (at(9), at(10), at(11)) else {
            continue;
        };
        out.push(NetCounters {
            name: name.to_string(),
            rx_packets,
            rx_errors,
            rx_drops,
            tx_packets,
            tx_errors,
            tx_drops,
        });
    }
    out
}

/// Adds the sockets of one `/proc/net/tcp`-shaped table to `states` (state code 1 to 11 in the fourth
/// column, hex), at most `limit` lines; returns the number of lines looked at. A line that is not a
/// socket (the header, a cut line, bytes that are not text) adds nothing.
pub(super) fn count_tcp_states<R: BufRead>(
    mut reader: R,
    states: &mut TcpStates,
    limit: usize,
) -> usize {
    let mut line = Vec::with_capacity(256);
    let mut lines = 0;
    while lines < limit {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        lines += 1;
        let Some(state) = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|f| !f.is_empty())
            .nth(3)
        else {
            continue;
        };
        if state.len() > 2 {
            continue;
        }
        let code = std::str::from_utf8(state)
            .ok()
            .and_then(|s| u8::from_str_radix(s, 16).ok());
        if let Some(code @ 1..=11) = code {
            let slot = &mut states.counts[usize::from(code) - 1];
            *slot = slot.saturating_add(1);
        }
    }
    lines
}

/// `/proc/net/sockstat` and `sockstat6` (the texts are given one after the other, the second may be
/// empty): `sockets: used N`, `TCP: inuse N orphan N tw N alloc N mem N`, `UDP: inuse N mem N`,
/// `UDPLITE: inuse N`, `RAW: inuse N`, `FRAG: inuse N memory N`, and the `6` forms in sockstat6.
/// `None` when neither text has a line it knows.
pub(super) fn parse_sockstat(v4: &str, v6: &str, page_kib: u64) -> Option<SocketStats> {
    let mut stats = SocketStats::default();
    let mut any = false;
    for text in [v4, v6] {
        for line in text.lines() {
            let Some((proto, rest)) = line.split_once(':') else {
                continue;
            };
            let proto = proto.trim().to_ascii_lowercase();
            let mut pairs = std::collections::HashMap::new();
            let mut fields = rest.split_whitespace();
            while let (Some(k), Some(v)) = (fields.next(), fields.next()) {
                if let Some(v) = parse_u64(v) {
                    pairs.insert(k, v);
                }
            }
            if proto == "sockets" {
                if let Some(used) = pairs.get("used") {
                    stats.sockets_used =
                        Some(stats.sockets_used.unwrap_or(0).saturating_add(*used));
                    any = true;
                }
                continue;
            }
            let Some(inuse) = pairs.get("inuse") else {
                continue;
            };
            any = true;
            // a protocol appears once per file; a name that is not a plain protocol is not ours, and a
            // file that lists more protocols than the kernel has is cut (the series are bounded)
            if proto.chars().all(|c| c.is_ascii_alphanumeric())
                && !proto.is_empty()
                && stats.in_use.len() < MAX_SOCKET_PROTOCOLS
            {
                stats.in_use.push((proto.clone(), *inuse));
            }
            match proto.as_str() {
                "tcp" => {
                    stats.tcp_orphans = pairs.get("orphan").copied();
                    stats.tcp_allocated = pairs.get("alloc").copied();
                    stats.tcp_mem_kib = pairs.get("mem").map(|p| p.saturating_mul(page_kib));
                }
                "udp" => {
                    stats.udp_mem_kib = pairs.get("mem").map(|p| p.saturating_mul(page_kib));
                }
                _ => {}
            }
        }
    }
    any.then_some(stats)
}

/// `/proc/net/snmp`: pairs of lines `Proto: name name ...` and `Proto: value value ...`. Only the
/// counters the host metrics use are read; a value that does not fit in 64 bits or that is negative
/// is skipped. `None` when no pair of lines is found.
pub(super) fn parse_snmp(text: &str) -> Option<SnmpCounters> {
    let mut found = SnmpCounters::default();
    let mut any = false;
    let mut lines = text.lines().peekable();
    while let Some(header) = lines.next() {
        let Some((proto, names)) = header.split_once(':') else {
            continue;
        };
        let Some(values_line) = lines.peek() else {
            break;
        };
        let Some((vproto, values)) = values_line.split_once(':') else {
            continue;
        };
        if vproto != proto {
            continue;
        }
        lines.next();
        for (name, value) in names.split_whitespace().zip(values.split_whitespace()) {
            let Some(value) = parse_u64(value) else {
                continue;
            };
            let slot = match (proto, name) {
                ("Tcp", "ActiveOpens") => &mut found.tcp_active_opens,
                ("Tcp", "PassiveOpens") => &mut found.tcp_passive_opens,
                ("Tcp", "AttemptFails") => &mut found.tcp_attempt_fails,
                ("Tcp", "EstabResets") => &mut found.tcp_estab_resets,
                ("Tcp", "RetransSegs") => &mut found.tcp_retrans_segs,
                ("Tcp", "InErrs") => &mut found.tcp_in_errors,
                ("Tcp", "OutRsts") => &mut found.tcp_out_resets,
                ("Udp", "InDatagrams") => &mut found.udp_in_datagrams,
                ("Udp", "OutDatagrams") => &mut found.udp_out_datagrams,
                ("Udp", "InErrors") => &mut found.udp_in_errors,
                ("Udp", "NoPorts") => &mut found.udp_no_ports,
                ("Udp", "RcvbufErrors") => &mut found.udp_rcvbuf_errors,
                ("Udp", "SndbufErrors") => &mut found.udp_sndbuf_errors,
                ("Ip", "InDiscards") => &mut found.ip_in_discards,
                ("Ip", "OutDiscards") => &mut found.ip_out_discards,
                _ => continue,
            };
            *slot = Some(value);
            any = true;
        }
    }
    any.then_some(found)
}

/// The speed of the interface `name` under `sys_net` (`/sys/class/net`): `speed` holds Mbit/s, `-1` or
/// an I/O error for an interface that has none (loopback, virtual, down).
pub(super) fn read_link(sys_net: &Path, name: &str) -> NetLink {
    let speed = read_line(&sys_net.join(name).join("speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v as u64);
    NetLink {
        name: name.to_string(),
        speed_mbit: speed,
    }
}
