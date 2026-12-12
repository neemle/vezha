//! VEZHA-35 PG2c-6 QA: a REAL kernel hole of three kinds (everything, only the data segments, only the server's FIN and RST), either address
//! family, closed on `Drop`. Shared by `qa_pg2c6_netfault.rs` (the adapter's pool) and the backend's `qa_pg2c6_netfault_tests.rs` (the
//! in-tree pool). Needs `CAP_NET_ADMIN`, `iptables` / `ip6tables`, `ss`, and `VEZHA_TEST_NETFAULT=1`.
#![allow(dead_code)]

use std::net::IpAddr;
use std::process::Command;

const TAG: &str = "qapg2c6-hole";

/// What the hole drops.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Every packet to and from the server address and port: a black hole (no ICMP, no RST).
    Full,
    /// Only the segments that carry data (the PSH flag) in both directions: the TCP handshake (SYN, SYN-ACK, ACK) and the pure ACKs get
    /// through, so a connect completes and the first data (the SSL request, the startup message) is swallowed: a hole in the handshake.
    DataOnly,
    /// Only what the server SENDS (the data it sends, its FIN and its RST) is dropped, its pure ACKs get through: the peer closes (its last
    /// message, `FATAL: terminating connection`, and its FIN are lost) or answers a dead connection with RST, and the client is never told:
    /// a half-open connection, the state of a peer that crashed or whose address moved.
    ServerFinRst,
}

/// A hole between this machine and ONE server address and port, closed on `Drop`; either address family.
pub struct Hole {
    ip: IpAddr,
    port: u16,
    kind: Kind,
}

impl Hole {
    pub fn to(url: &str, kind: Kind) -> Self {
        assert_eq!(
            std::env::var("VEZHA_TEST_NETFAULT").as_deref(),
            Ok("1"),
            "VEZHA_TEST_NETFAULT=1 is needed: this test changes the firewall of the machine"
        );
        let (host, port) = host_port(url);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = host
            .parse()
            .expect("VEZHA_TEST_DATABASE_URL must hold a NUMERIC address (a host name resolves to both families)");
        let hole = Self { ip, port, kind };
        hole.heal();
        assert!(hole.insert(), "the firewall can be changed (CAP_NET_ADMIN)");
        hole.heal();
        hole
    }

    fn tool(&self) -> &'static str {
        if self.ip.is_ipv6() {
            "ip6tables"
        } else {
            "iptables"
        }
    }

    /// The rule specs of the kind: `(chain, the rest of the rule)`.
    fn rules(&self) -> Vec<(String, Vec<String>)> {
        let ip = self.ip.to_string();
        let port = self.port.to_string();
        let tail = |flags: &[&str]| {
            let mut v: Vec<String> = flags.iter().map(|s| (*s).to_string()).collect();
            v.extend(
                ["-m", "comment", "--comment", TAG, "-j", "DROP"]
                    .into_iter()
                    .map(String::from),
            );
            v
        };
        let out = |flags: &[&str]| {
            let mut v: Vec<String> = ["-p", "tcp", "-d", &ip, "--dport", &port]
                .into_iter()
                .map(String::from)
                .collect();
            v.extend(tail(flags));
            ("OUTPUT".to_string(), v)
        };
        let inp = |flags: &[&str]| {
            let mut v: Vec<String> = ["-p", "tcp", "-s", &ip, "--sport", &port]
                .into_iter()
                .map(String::from)
                .collect();
            v.extend(tail(flags));
            ("INPUT".to_string(), v)
        };
        match self.kind {
            Kind::Full => vec![out(&[]), inp(&[])],
            Kind::DataOnly => vec![
                out(&["--tcp-flags", "PSH", "PSH"]),
                inp(&["--tcp-flags", "PSH", "PSH"]),
            ],
            Kind::ServerFinRst => vec![
                inp(&["--tcp-flags", "RST", "RST"]),
                inp(&["--tcp-flags", "FIN", "FIN"]),
                inp(&["--tcp-flags", "PSH", "PSH"]),
            ],
        }
    }

    fn run(&self, op: &str, chain: &str, spec: &[String]) -> bool {
        let mut args: Vec<String> = vec!["-w".into(), "10".into(), op.into(), chain.into()];
        if op == "-I" {
            args.push("1".into());
        }
        args.extend(spec.iter().cloned());
        Command::new(self.tool())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("`{}` could not be run: {e}", self.tool()))
            .status
            .success()
    }

    fn insert(&self) -> bool {
        self.rules()
            .iter()
            .all(|(chain, spec)| self.run("-I", chain, spec))
    }

    pub fn open(&self) {
        assert!(self.insert(), "the rules were added");
    }

    /// Closes the hole (every copy of the rules).
    pub fn heal(&self) -> bool {
        let mut any = false;
        for (chain, spec) in self.rules() {
            while self.run("-D", &chain, &spec) {
                any = true;
            }
        }
        any
    }

    fn dst(&self) -> String {
        if self.ip.is_ipv6() {
            format!("[{}]:{}", self.ip, self.port)
        } else {
            format!("{}:{}", self.ip, self.port)
        }
    }

    /// How many connections of this machine to the server the kernel lists as ESTABLISHED.
    pub fn established(&self) -> usize {
        let out = Command::new("ss")
            .args(["-H", "-t", "-n", "state", "established", "dst"])
            .arg(self.dst())
            .output()
            .expect("ss runs");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    }

    /// Seconds still to run on the keepalive timer of every established connection to the server (`ss -o`).
    pub fn keepalive_timers(&self) -> Vec<f64> {
        let out = Command::new("ss")
            .args(["-t", "-n", "-o", "state", "established", "dst"])
            .arg(self.dst())
            .output()
            .expect("ss runs");
        parse_keepalive_timers(&String::from_utf8_lossy(&out.stdout))
    }
}

impl Drop for Hole {
    fn drop(&mut self) {
        self.heal();
    }
}

/// `host:port` of a `postgres://[user[:password]@]host[:port]/db` URL (the port defaults to 5432). (A copy of `netfault::host_port`: this
/// file is included by the backend's tests too, whose own include of `netfault.rs` belongs to another module of the same crate, and the
/// same file as two modules is `clippy::duplicate_mod`.)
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

/// The remaining seconds of every `timer:(keepalive,<time>,<n>)` of `ss -o` output (`7.512ms`, `8.5sec`, `1min12sec`, `2hour`).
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
            _ => 0.0,
        };
        number.clear();
    }
    total
}
