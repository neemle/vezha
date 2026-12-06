//! VEZHA-35 PG2c-5: a REAL network fault for the tests that need the kernel to do the dropping (`real_netfault_*`).
//!
//! The in-process endpoint of `fault.rs` swallows a statement AFTER the test process's own kernel has acknowledged it, so TCP never
//! retransmits and `tcp_user_timeout` can never fire: a black hole made there cannot say anything about the socket options. This one
//! drops the packets in the kernel of the machine the tests run on (`iptables`, both directions, one server address and port), which is
//! what a dead route, a firewall that starts to drop or a failed-over virtual IP look like to the connection.
//!
//! It needs `CAP_NET_ADMIN` and `iptables` (root in a container started with `--cap-add NET_ADMIN`), and it changes the firewall of the
//! machine for the seconds the hole is open, so it is OFF unless `VEZHA_TEST_NETFAULT=1` is set (`scripts/ci/netfault-tests.sh` sets it
//! and runs nothing else). The rules carry a comment tag; a hole that a killed test left behind is removed by the next one, and the
//! `Drop` of the guard closes it.
#![allow(dead_code)]

use std::net::{SocketAddr, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;

/// The environment switch (`1`) that allows a test to change the firewall of this machine.
pub const NETFAULT_ENV: &str = "VEZHA_TEST_NETFAULT";
const TAG: &str = "vezha-netfault";

/// A hole in the network between this machine and ONE server (address and port), closed on `Drop`.
pub struct NetHole {
    server: SocketAddr,
    open: bool,
}

/// `host:port` of a `postgres://[user[:password]@]host[:port]/db` URL (the port defaults to 5432).
pub fn host_port(url: &str) -> (String, u16) {
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split(['/', '?']).next())
        .unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    match hostport.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(5432)),
        None => (hostport.to_string(), 5432),
    }
}

/// `iptables` for an IPv4 server, `ip6tables` for an IPv6 one (PG2c-6: the address family is the one of the test database's URL).
fn iptables(v6: bool, args: &[&str]) -> bool {
    let tool = if v6 { "ip6tables" } else { "iptables" };
    let out = Command::new(tool)
        .args(["-w", "10"])
        .args(args)
        .output()
        .unwrap_or_else(|e| {
            panic!("`{tool}` could not be run ({e}): the real-network tests need iptables and CAP_NET_ADMIN")
        });
    out.status.success()
}

impl NetHole {
    /// The hole for the server of `url` (still closed). Panics when the switch is off, `iptables` is not there or the firewall cannot
    /// be changed: a test that asked for a real network fault must not pass without one. A host name resolves to its IPv4 address when it
    /// has one; an IPv6 literal (`postgres://u@[fd00:c5::2]:5432/db`) makes the hole an IPv6 one (`ip6tables`).
    pub fn to(url: &str) -> Self {
        assert_eq!(
            std::env::var(NETFAULT_ENV).as_deref(),
            Ok("1"),
            "{NETFAULT_ENV}=1 is needed: this test changes the firewall of the machine (scripts/ci/netfault-tests.sh)"
        );
        let (host, port) = host_port(url);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let addresses: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .unwrap_or_else(|e| panic!("the test database host does not resolve: {e}"))
            .collect();
        let server = addresses
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .or_else(|| addresses.first().copied())
            .expect("an address of the test database host");
        let hole = Self {
            server,
            open: false,
        };
        // a hole left behind by a killed test is closed first
        while hole.delete_rules() {}
        // the check that this process may change the firewall at all, before a test relies on it
        assert!(
            hole.insert_rules(),
            "iptables could not add a rule: the real-network tests need CAP_NET_ADMIN (docker run --cap-add NET_ADMIN)"
        );
        while hole.delete_rules() {}
        hole
    }

    /// Both directions of the one server address and port: what leaves for it and what comes from it is dropped (no ICMP, no RST: the
    /// peers hear nothing, the way a black hole is silent).
    fn rules(&self) -> [Vec<String>; 2] {
        let ip = self.server.ip().to_string();
        let port = self.server.port().to_string();
        let common = |chain: &str, dir: [&str; 2]| {
            vec![
                chain.to_string(),
                "-p".into(),
                "tcp".into(),
                dir[0].into(),
                ip.clone(),
                dir[1].into(),
                port.clone(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                TAG.into(),
                "-j".into(),
                "DROP".into(),
            ]
        };
        [
            common("OUTPUT", ["-d", "--dport"]),
            common("INPUT", ["-s", "--sport"]),
        ]
    }

    fn insert_rules(&self) -> bool {
        self.rules().iter().all(|rule| {
            let mut args = vec![rule[0].as_str(), "1"];
            // `-I CHAIN 1 <spec>`: first in the chain, ahead of any ACCEPT
            args.insert(0, "-I");
            args.extend(rule[1..].iter().map(String::as_str));
            iptables(self.server.is_ipv6(), &args)
        })
    }

    /// Deletes one copy of each rule; true when there was one to delete.
    fn delete_rules(&self) -> bool {
        let mut any = false;
        for rule in self.rules() {
            let mut args = vec!["-D"];
            args.extend(rule.iter().map(String::as_str));
            any |= iptables(self.server.is_ipv6(), &args);
        }
        any
    }

    /// The network starts to drop everything between this machine and the server.
    pub fn open(&mut self) {
        assert!(self.insert_rules(), "iptables could not add the rules");
        self.open = true;
    }

    /// The network is back.
    pub fn heal(&mut self) {
        while self.delete_rules() {}
        self.open = false;
    }

    /// How many connections of this machine to the server the kernel lists as ESTABLISHED (`ss`): a connection the kernel has closed is
    /// not listed any more, whatever the process above it still believes.
    pub fn established(&self) -> usize {
        let out = Command::new("ss")
            .args(["-H", "-t", "-n", "state", "established", "dst"])
            .arg(if self.server.is_ipv6() {
                format!("[{}]:{}", self.server.ip(), self.server.port())
            } else {
                format!("{}:{}", self.server.ip(), self.server.port())
            })
            .output()
            .unwrap_or_else(|e| panic!("`ss` could not be run ({e}): the tests need iproute2"));
        assert!(out.status.success(), "ss failed");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    }

    /// The seconds still to run on the KEEPALIVE timer of every established connection of this machine to the server (what `ss -o`
    /// prints): the socket option as the kernel really holds it, not as a connection string says it. Empty when there is none.
    pub fn keepalive_timers(&self) -> Vec<f64> {
        let out = Command::new("ss")
            .args(["-t", "-n", "-o", "state", "established", "dst"])
            .arg(if self.server.is_ipv6() {
                format!("[{}]:{}", self.server.ip(), self.server.port())
            } else {
                format!("{}:{}", self.server.ip(), self.server.port())
            })
            .output()
            .unwrap_or_else(|e| panic!("`ss` could not be run ({e}): the tests need iproute2"));
        assert!(out.status.success(), "ss failed");
        parse_keepalive_timers(&String::from_utf8_lossy(&out.stdout))
    }
}

impl Drop for NetHole {
    fn drop(&mut self) {
        while self.delete_rules() {}
    }
}

/// The remaining seconds of every `timer:(keepalive,<time>,<n>)` of `ss -o` output. The time is written like `7.512ms`, `8.5sec`,
/// `1min12sec` or `2hour`.
pub fn parse_keepalive_timers(output: &str) -> Vec<f64> {
    output
        .split("timer:(keepalive,")
        .skip(1)
        .filter_map(|rest| rest.split(',').next())
        .map(parse_ss_time)
        .collect()
}

fn parse_ss_time(text: &str) -> f64 {
    let (mut total, mut number) = (0.0, String::new());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            number.push(c);
            continue;
        }
        let mut unit = c.to_string();
        while let Some(next) = chars.peek() {
            if next.is_ascii_alphabetic() {
                unit.push(*next);
                chars.next();
            } else {
                break;
            }
        }
        let value: f64 = number.parse().unwrap_or(0.0);
        total += match unit.as_str() {
            "ms" => value / 1000.0,
            "sec" => value,
            "min" => value * 60.0,
            "hour" => value * 3600.0,
            "day" | "days" => value * 86_400.0,
            _ => 0.0,
        };
        number.clear();
    }
    total
}

/// The kernel's give-up for unacknowledged data without `TCP_USER_TIMEOUT`: `tcp_retries2` retransmissions (15 on a stock kernel,
/// about 15 minutes). `None` when the sysctl cannot be read.
pub fn tcp_retries2() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_retries2")
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

/// A pause for the tests' own pacing (the bounds themselves are the kernel's).
pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
