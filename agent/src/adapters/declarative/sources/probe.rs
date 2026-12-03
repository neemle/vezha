//! The `probe` source (VEZHA-208 S2): active checks of targets the operator configured: a TCP connect, an
//! HTTP GET, a DNS resolution, a TLS certificate expiry. Each target is a row of `targets` in the
//! collector's table (`name`, `address`, and the expectation of the check); a definition names only the
//! check and which of its results it wants as metrics.
//!
//! Results (the `expr` of a metric): `up` (1 when the check met its expectation, else 0), `latency_ms`
//! (only when the check got an answer), and per check: `status_code` and `response_bytes` (http),
//! `answers` (dns: the number of addresses), `days_until_expiry` (tls, negative when expired). Every point
//! carries the label `target` = the target's configured name (never its address: an address may hold
//! a secret or be unbounded).
//!
//! * `tcp`: `address = "host:port"`; up = the connection was accepted.
//! * `http`: `address = "http(s)://host/path"`; up = the status is one of `expect_status` (default
//!   `200-299`) and, when `expect_body` is a pattern, the body matches it. Redirects stay on the origin
//!   (see `net.rs`); an off-origin redirect is a 3xx answer, not followed.
//! * `dns`: `address = "name"`; up = the system resolver answered with at least one address (and the
//!   one in `expect_address`, if given).
//! * `tls`: `address = "https://host:port/"`; the certificate the server presents is read WITHOUT
//!   being trusted (an expired or self-signed certificate is exactly what the check is for), and its
//!   expiry is measured; up = the handshake and a response happened. Only HTTPS endpoints in v1 (a
//!   STARTTLS mail server is not reachable this way).
//!
//! Bounds: at most 32 targets; the checks run side by side on at most 16 short-lived threads and share
//! the collector's timeout (a hung target costs its own thread until its timeout and delays no other
//! target); a name lookup that does not return is abandoned and at most 4 are outstanding, so a hung
//! resolver cannot pile up threads.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;

use super::{Source, SourceError};
use crate::adapters::declarative::binding::{Plan, ProbeTarget, MAX_PROBE_TARGETS};
use crate::adapters::declarative::definition::ProbeCheck;
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::net::{self, Request};
use crate::adapters::declarative::pattern;

pub const MAX_PARALLEL: usize = 16;
pub const MAX_LOOKUPS_IN_FLIGHT: usize = 4;

/// The results a check offers (the `expr` of a probe metric).
pub fn results(check: ProbeCheck) -> &'static [&'static str] {
    match check {
        ProbeCheck::Tcp => &["up", "latency_ms"],
        ProbeCheck::Http => &["up", "latency_ms", "status_code", "response_bytes"],
        ProbeCheck::Dns => &["up", "latency_ms", "answers"],
        ProbeCheck::Tls => &["up", "latency_ms", "days_until_expiry"],
    }
}

/// What one check found.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Outcome {
    pub up: bool,
    pub latency_ms: Option<f64>,
    pub status_code: Option<f64>,
    pub response_bytes: Option<f64>,
    pub answers: Option<f64>,
    pub days_until_expiry: Option<f64>,
}

impl Outcome {
    fn get(&self, result: &str) -> Option<f64> {
        match result {
            "up" => Some(if self.up { 1.0 } else { 0.0 }),
            "latency_ms" => self.latency_ms,
            "status_code" => self.status_code,
            "response_bytes" => self.response_bytes,
            "answers" => self.answers,
            "days_until_expiry" => self.days_until_expiry,
            _ => None,
        }
    }
}

struct Target {
    name: String,
    address: String,
    url: Option<reqwest::Url>,
    expect_status: Vec<(u16, u16)>,
    expect_body: Option<Regex>,
    expect_address: Option<IpAddr>,
}

pub struct ProbeSource {
    check: ProbeCheck,
    targets: Vec<Target>,
    /// (metric name, result) pairs, in the definition's order.
    metrics: Vec<(String, String)>,
    timeout: Duration,
    max_bytes: usize,
    insecure: bool,
    lookups: Arc<AtomicUsize>,
}

fn parse_status_ranges(list: &[String]) -> Result<Vec<(u16, u16)>, String> {
    if list.is_empty() {
        return Ok(vec![(200, 299)]);
    }
    let mut out = Vec::new();
    for item in list.iter().take(16) {
        let (lo, hi) = match item.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
            None => (item.trim().parse::<u16>(), item.trim().parse::<u16>()),
        };
        match (lo, hi) {
            (Ok(lo), Ok(hi)) if (100..=599).contains(&lo) && lo <= hi && hi <= 599 => {
                out.push((lo, hi))
            }
            _ => {
                return Err("expect_status is a list of \"200\" or \"200-299\" (100..=599)".into())
            }
        }
    }
    Ok(out)
}

impl ProbeSource {
    pub fn new(plan: &Plan, check: ProbeCheck) -> Result<Self, String> {
        let raw = &plan.binding.targets;
        if raw.is_empty() {
            return Err("a probe collector needs targets = [{ name = .., address = .. }]".into());
        }
        if raw.len() > MAX_PROBE_TARGETS {
            return Err("more than 32 probe targets".into());
        }
        let mut targets: Vec<Target> = Vec::new();
        for t in raw {
            if targets.iter().any(|o| o.name == t.name) {
                return Err("two probe targets have the same name".into());
            }
            targets.push(Self::target(check, t)?);
        }
        let metrics = plan
            .definition
            .metrics
            .iter()
            .map(|(name, m)| (name.clone(), m.expr.clone()))
            .collect();
        Ok(Self {
            check,
            targets,
            metrics,
            timeout: plan.timeout,
            max_bytes: plan.binding.max_response_bytes.unwrap_or(1024 * 1024),
            insecure: plan.binding.insecure_skip_verify,
            lookups: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn target(check: ProbeCheck, t: &ProbeTarget) -> Result<Target, String> {
        if t.name.is_empty()
            || t.name.len() > 64
            || !t
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err("a probe target name is 1 to 64 of letters, digits, _ . -".into());
        }
        let mut target = Target {
            name: t.name.clone(),
            address: t.address.clone(),
            url: None,
            expect_status: Vec::new(),
            expect_body: None,
            expect_address: None,
        };
        if check != ProbeCheck::Http && (!t.expect_status.is_empty() || t.expect_body.is_some()) {
            return Err("expect_status and expect_body apply to http probes only".into());
        }
        if check != ProbeCheck::Dns && t.expect_address.is_some() {
            return Err("expect_address applies to dns probes only".into());
        }
        match check {
            ProbeCheck::Tcp => {
                split_host_port(&t.address)?;
            }
            ProbeCheck::Http => {
                target.url = Some(net::validate_target(&t.address, None, false)?);
                target.expect_status = parse_status_ranges(&t.expect_status)?;
                if let Some(p) = &t.expect_body {
                    target.expect_body = Some(pattern::compile(p)?);
                }
            }
            ProbeCheck::Tls => {
                let url = net::validate_target(&t.address, None, false)?;
                if url.scheme() != "https" {
                    return Err("a tls probe target is an https:// URL".into());
                }
                target.url = Some(url);
            }
            ProbeCheck::Dns => {
                let host = &t.address;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                {
                    return Err("a dns probe target is a host name (letters, digits, . -)".into());
                }
                if let Some(a) = &t.expect_address {
                    target.expect_address = Some(
                        a.parse::<IpAddr>()
                            .map_err(|_| "expect_address is not an IP address".to_string())?,
                    );
                }
            }
        }
        Ok(target)
    }

    /// Run one check, with at most `timeout` to do it.
    fn check_one(&self, target: &Target, timeout: Duration) -> Outcome {
        let started = Instant::now();
        let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
        match self.check {
            ProbeCheck::Tcp => {
                let Ok((host, port)) = split_host_port(&target.address) else {
                    return Outcome::default();
                };
                let deadline = started + timeout;
                let Some(addrs) = resolve(&host, port, timeout, &self.lookups) else {
                    return Outcome::default();
                };
                for addr in addrs.into_iter().take(4) {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    if TcpStream::connect_timeout(&addr, left).is_ok() {
                        return Outcome {
                            up: true,
                            latency_ms: Some(ms(started)),
                            ..Outcome::default()
                        };
                    }
                }
                Outcome::default()
            }
            ProbeCheck::Dns => match resolve(&target.address, 0, timeout, &self.lookups) {
                Some(addrs) if !addrs.is_empty() => {
                    let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
                    let ok = target.expect_address.is_none_or(|want| ips.contains(&want));
                    Outcome {
                        up: ok,
                        latency_ms: Some(ms(started)),
                        answers: Some(ips.len() as f64),
                        ..Outcome::default()
                    }
                }
                _ => Outcome::default(),
            },
            ProbeCheck::Http => {
                let Some(url) = target.url.as_ref() else {
                    return Outcome::default();
                };
                let need_body = target.expect_body.is_some();
                let response = net::get(&Request {
                    url,
                    auth: None,
                    timeout,
                    max_bytes: self.max_bytes,
                    insecure: self.insecure,
                    want_cert: false,
                    read_body: need_body,
                    accept: "*/*",
                });
                match response {
                    Ok(r) => {
                        let status_ok = target
                            .expect_status
                            .iter()
                            .any(|(lo, hi)| (*lo..=*hi).contains(&r.status));
                        let body_ok = target
                            .expect_body
                            .as_ref()
                            .is_none_or(|re| re.is_match(&String::from_utf8_lossy(&r.body)));
                        Outcome {
                            up: status_ok && body_ok,
                            latency_ms: Some(r.elapsed.as_secs_f64() * 1000.0),
                            status_code: Some(f64::from(r.status)),
                            response_bytes: need_body.then_some(r.body.len() as f64),
                            ..Outcome::default()
                        }
                    }
                    Err(_) => Outcome::default(),
                }
            }
            ProbeCheck::Tls => {
                let Some(url) = target.url.as_ref() else {
                    return Outcome::default();
                };
                // the certificate is measured, not trusted: an expired one is the thing to report
                let response = net::get(&Request {
                    url,
                    auth: None,
                    timeout,
                    max_bytes: 1024,
                    insecure: true,
                    want_cert: true,
                    read_body: false,
                    accept: "*/*",
                });
                match response {
                    Ok(r) => {
                        let days = r.peer_cert.as_deref().and_then(days_until_expiry);
                        Outcome {
                            up: days.is_some(),
                            latency_ms: Some(r.elapsed.as_secs_f64() * 1000.0),
                            days_until_expiry: days,
                            ..Outcome::default()
                        }
                    }
                    Err(_) => Outcome::default(),
                }
            }
        }
    }

    /// Check every target: side by side, at most [`MAX_PARALLEL`] at a time.
    pub fn check_all(&self) -> Vec<Outcome> {
        let rounds = self.targets.len().div_ceil(MAX_PARALLEL).max(1) as u32;
        let per_target = self.timeout / rounds;
        let mut outcomes = vec![Outcome::default(); self.targets.len()];
        for (chunk, out) in self
            .targets
            .chunks(MAX_PARALLEL)
            .zip(outcomes.chunks_mut(MAX_PARALLEL))
        {
            std::thread::scope(|scope| {
                for (target, slot) in chunk.iter().zip(out.iter_mut()) {
                    scope.spawn(move || {
                        *slot = self.check_one(target, per_target);
                    });
                }
            });
        }
        outcomes
    }

    /// The mapping of outcomes into points.
    pub fn map(&self, outcomes: &[Outcome], em: &mut Emitter) {
        for (target, outcome) in self.targets.iter().zip(outcomes) {
            let labels = [("target".to_string(), target.name.clone())];
            for (name, result) in &self.metrics {
                if let Some(v) = outcome.get(result) {
                    em.emit(name, &labels, v);
                }
            }
        }
    }
}

impl Source for ProbeSource {
    fn run(&self, em: &mut Emitter, _started: Instant) -> Result<(), SourceError> {
        let outcomes = self.check_all();
        self.map(&outcomes, em);
        Ok(())
    }
}

/// `host:port`, `[v6]:port`.
fn split_host_port(address: &str) -> Result<(String, u16), String> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or("a tcp probe target is host:port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .map_err(|_| "the port is not a number".to_string())?;
    if host.is_empty()
        || host.len() > 253
        || port == 0
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("a tcp probe target is host:port".into());
    }
    Ok((host.to_string(), port))
}

/// The addresses of a name, found on a thread of its own that is abandoned at the timeout; none
/// when it does not answer in time, fails, or too many lookups are already outstanding.
pub fn resolve(
    host: &str,
    port: u16,
    timeout: Duration,
    in_flight: &Arc<AtomicUsize>,
) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    // A slot is WAITED for, up to the lookup's own timeout (VEZHA-208 S3 QA F-9): `check_all` starts up to
    // `MAX_PARALLEL` (16) targets at once, so a refusal at the first full counter made the fifth to the
    // sixteenth name of one collector "not resolve" for as long as the first four took (milliseconds), and
    // `probe_dns`' `no_resolution` alert fired for names that resolve. A stuck resolver still holds its
    // slots (the lookups are abandoned, not cancelled), so a waiter gives up at its deadline.
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if in_flight.fetch_add(1, Ordering::AcqRel) < MAX_LOOKUPS_IN_FLIGHT {
            break;
        }
        in_flight.fetch_sub(1, Ordering::AcqRel);
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let timeout = deadline.saturating_duration_since(std::time::Instant::now());
    let (tx, rx) = mpsc::channel();
    let host = host.to_string();
    let counter = Arc::clone(in_flight);
    let spawned = std::thread::Builder::new()
        .name("vezha-lookup".into())
        .spawn(move || {
            let found = (host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            counter.fetch_sub(1, Ordering::AcqRel);
            let _ = tx.send(found.ok());
        });
    if spawned.is_err() {
        in_flight.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    rx.recv_timeout(timeout).ok().flatten()
}

/// Days from now to the `notAfter` of a DER certificate.
pub fn days_until_expiry(der: &[u8]) -> Option<f64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some((not_after - now) as f64 / 86400.0)
}
