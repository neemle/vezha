//! TCP connection states, socket counts, protocol error counters and link speed (VEZHA-208 S1b), every
//! ten seconds: the tables behind them (`/proc/net/tcp`, `/proc/net/snmp`, one sysfs file per
//! interface) are the expensive part of the network and do not change in a second.
//!
//! * `tcp.connections{state}`: the sockets in each of the 11 TCP states, IPv4 and IPv6 together; all
//!   11 states are reported on every run, zeros included, so that a state that empties is a 0 and not a
//!   gap;
//! * `sock.*`: the counts of `/proc/net/sockstat`;
//! * `tcp.*_s`, `udp.*_s`, `ip.*_s`: per-second rates of the protocol counters of `/proc/net/snmp`
//!   (retransmitted segments, resets, failed connection attempts, UDP datagrams and errors, discards);
//! * `net.speed_mbit{iface}`: the link speed of the interfaces that have one (at most
//!   [`MAX_LINKS`], in name order).

use std::sync::Arc;

use super::rate::{capped, growth, per_second, Points, Previous};
use super::spec::slow;
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{PlatformProbe, SnmpCounters, TCP_STATES};
use crate::wire::CollectionFeature;

/// The interfaces whose speed is reported.
pub const MAX_LINKS: usize = 32;

/// 32 speeds, 11 states, about 12 socket counts and 15 rates: 70 at the cap.
const SERIES_BUDGET: usize = 160;

pub struct NetworkStateCollector {
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    previous: Previous<SnmpCounters>,
}

impl NetworkStateCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            previous: Previous::new(),
        }
    }
}

impl Collector for NetworkStateCollector {
    fn describe(&self) -> CollectorSpec {
        slow(
            "network_state",
            Some(CollectionFeature::Network),
            SERIES_BUDGET,
        )
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut out = Points::new();

        if let Some(states) = self.probe.tcp_states() {
            for (name, count) in TCP_STATES.iter().zip(states.counts) {
                out.labelled("tcp.connections", &[("state", name)], count as f64);
            }
        }

        if let Some(s) = self.probe.socket_stats() {
            if let Some(total) = s.sockets_used {
                out.gauge("sock.total", total as f64);
            }
            for (proto, in_use) in &s.in_use {
                out.labelled("sock.in_use", &[("proto", proto)], *in_use as f64);
            }
            if let Some(v) = s.tcp_orphans {
                out.gauge("sock.tcp_orphans", v as f64);
            }
            if let Some(v) = s.tcp_allocated {
                out.gauge("sock.tcp_allocated", v as f64);
            }
            if let Some(v) = s.tcp_mem_kib {
                out.gauge("sock.tcp_mem_kib", v as f64);
            }
            if let Some(v) = s.udp_mem_kib {
                out.gauge("sock.udp_mem_kib", v as f64);
            }
        }

        if let Some(now) = self.probe.snmp_counters() {
            if let Some((seconds, before)) = self.previous.exchange(self.clock.now(), now) {
                let rate = |out: &mut Points, key: &str, b: Option<u64>, n: Option<u64>| {
                    if let Some(grown) = b.zip(n).and_then(|(b, n)| growth(b, n)) {
                        out.gauge(key, per_second(grown, seconds));
                    }
                };
                rate(
                    &mut out,
                    "tcp.retrans_segs_s",
                    before.tcp_retrans_segs,
                    now.tcp_retrans_segs,
                );
                rate(
                    &mut out,
                    "tcp.active_opens_s",
                    before.tcp_active_opens,
                    now.tcp_active_opens,
                );
                rate(
                    &mut out,
                    "tcp.passive_opens_s",
                    before.tcp_passive_opens,
                    now.tcp_passive_opens,
                );
                rate(
                    &mut out,
                    "tcp.attempt_fails_s",
                    before.tcp_attempt_fails,
                    now.tcp_attempt_fails,
                );
                rate(
                    &mut out,
                    "tcp.estab_resets_s",
                    before.tcp_estab_resets,
                    now.tcp_estab_resets,
                );
                rate(
                    &mut out,
                    "tcp.in_errors_s",
                    before.tcp_in_errors,
                    now.tcp_in_errors,
                );
                rate(
                    &mut out,
                    "tcp.out_resets_s",
                    before.tcp_out_resets,
                    now.tcp_out_resets,
                );
                rate(
                    &mut out,
                    "udp.in_datagrams_s",
                    before.udp_in_datagrams,
                    now.udp_in_datagrams,
                );
                rate(
                    &mut out,
                    "udp.out_datagrams_s",
                    before.udp_out_datagrams,
                    now.udp_out_datagrams,
                );
                rate(
                    &mut out,
                    "udp.in_errors_s",
                    before.udp_in_errors,
                    now.udp_in_errors,
                );
                rate(
                    &mut out,
                    "udp.no_ports_s",
                    before.udp_no_ports,
                    now.udp_no_ports,
                );
                rate(
                    &mut out,
                    "udp.rcvbuf_errors_s",
                    before.udp_rcvbuf_errors,
                    now.udp_rcvbuf_errors,
                );
                rate(
                    &mut out,
                    "udp.sndbuf_errors_s",
                    before.udp_sndbuf_errors,
                    now.udp_sndbuf_errors,
                );
                rate(
                    &mut out,
                    "ip.in_discards_s",
                    before.ip_in_discards,
                    now.ip_in_discards,
                );
                rate(
                    &mut out,
                    "ip.out_discards_s",
                    before.ip_out_discards,
                    now.ip_out_discards,
                );
            }
        }

        let links: Vec<_> = self
            .probe
            .net_links()
            .into_iter()
            .filter(|l| l.speed_mbit.is_some())
            .collect();
        let (links, _left_out) = capped(links, MAX_LINKS, |l| &l.name);
        for link in links {
            if let Some(speed) = link.speed_mbit {
                out.labelled("net.speed_mbit", &[("iface", &link.name)], speed as f64);
            }
        }
        Samples::metrics(out.into_vec())
    }
}
