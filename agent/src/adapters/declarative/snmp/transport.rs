//! The UDP side of the SNMP source (VEZHA-208 S4b): one socket for one run, one operator-configured
//! peer, requests with random ids, responses accepted only when everything about them matches.
//!
//! The rules, each with tests in `security_tests.rs` and `codec_tests.rs` of this module:
//!
//! * ONE SOCKET PER RUN, bound to the unspecified address of the target's family and an ephemeral
//!   port, dropped when the run ends. It sends to the target and to nothing else: [`UdpSession`] has no
//!   method that takes another address, and the target was refused at configuration if it was a
//!   broadcast, multicast or unspecified address.
//! * A datagram is READ only if it comes from the target's IP address and port (an IPv4-mapped IPv6
//!   source counts as its IPv4 address); the source is checked here, in the code, not left to the kernel,
//!   so that a datagram from anyone else (a spoofer on the LAN, a stale reply from an address that has
//!   moved) is counted and dropped.
//! * The REQUEST ID is random per request, from the operating system's generator ([`OsIds`]); a response
//!   is accepted only if it echoes an id of a request of THIS exchange (the first try and its retries),
//!   so a late reply to an earlier exchange, a replay and a guess are dropped; the exchange ends at the
//!   first accepted response, so a duplicate of it has nothing to match.
//! * A datagram from the right source that does not decode (garbage, a Report, a trap, another
//!   community, the wrong version) is dropped and counted and the wait goes on, so one junk packet
//!   cannot end an exchange early; at most [`MAX_DATAGRAMS_PER_EXCHANGE`] datagrams are examined in an
//!   exchange (`flood`), so an endless stream of them is bounded work.
//! * TIMEOUTS: a total deadline for the whole run (the collector's timeout), at most
//!   [`MAX_RETRIES`] retries of a request, each try waiting at most its share of the time; every wait
//!   is cut to the deadline, so a hung or slow target costs the worker the timeout and no more.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rand::TryRngCore;

use super::config::{same_endpoint, Community};
use super::message::{decode_response, encode_request, RequestKind, Response};
use super::oid::Oid;

/// A request is sent again at most twice (three tries in all), inside the run's deadline.
pub const MAX_RETRIES: u32 = 2;
/// Datagrams examined in one exchange, whatever they are: an endless stream is not an exchange.
pub const MAX_DATAGRAMS_PER_EXCHANGE: usize = 256;
/// The shortest wait for one try.
pub const MIN_ATTEMPT: Duration = Duration::from_millis(100);
const RECV_BUFFER: usize = 65_536;

/// Why a run or an exchange failed: a class from a fixed vocabulary, never text of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmpError(pub &'static str);

/// Where request ids come from.
pub trait IdSource: Send {
    /// An id in 1..=i32::MAX.
    fn next_id(&mut self) -> Result<i32, SnmpError>;
}

/// The operating system's random generator. An id the attacker cannot guess is what makes a forged
/// response (from a host that can send from the target's address) a gamble per datagram.
pub struct OsIds;

impl IdSource for OsIds {
    fn next_id(&mut self) -> Result<i32, SnmpError> {
        let mut raw = [0u8; 4];
        rand::rngs::OsRng
            .try_fill_bytes(&mut raw)
            .map_err(|_| SnmpError("rng"))?;
        let id = (u32::from_be_bytes(raw) & 0x7fff_ffff) as i32;
        Ok(id.max(1))
    }
}

/// What becomes of a datagram that arrived.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Accepted(Response),
    /// Not from the target's address and port.
    WrongSource,
    /// From the target, a response, but of no request of this exchange.
    WrongId,
    /// From the target but not a response to us (garbage, another community or version, a Report, a
    /// trap, a request, too many bindings).
    Malformed,
}

/// The whole decision about one datagram, a pure function: the source is checked first (a datagram
/// from anyone else is not even decoded), then the message, then the request id against the ids of
/// the exchange. Only [`Verdict::Accepted`] is ever used.
pub fn classify(
    datagram: &[u8],
    source: SocketAddr,
    peer: SocketAddr,
    community: &[u8],
    sent_ids: &[i32],
    max_varbinds: usize,
) -> Verdict {
    if !same_endpoint(source, peer) {
        return Verdict::WrongSource;
    }
    match decode_response(datagram, community, max_varbinds) {
        Ok(response) if sent_ids.contains(&response.request_id) => Verdict::Accepted(response),
        Ok(_) => Verdict::WrongId,
        Err(_) => Verdict::Malformed,
    }
}

/// One request and its answer. The walk logic is written against this trait, so it runs the same way
/// over a socket and over an in-memory MIB in a test.
pub trait Session {
    fn exchange(
        &mut self,
        kind: RequestKind,
        oids: &[Oid],
        max_varbinds: usize,
    ) -> Result<Response, SnmpError>;
}

/// What a session did, for tests and probes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub sent: u32,
    pub accepted: u32,
    pub wrong_source: u32,
    pub wrong_id: u32,
    pub malformed: u32,
}

pub struct UdpSession {
    socket: UdpSocket,
    peer: SocketAddr,
    community: Community,
    ids: Box<dyn IdSource>,
    deadline: Instant,
    attempt: Duration,
    retries: u32,
    buf: Vec<u8>,
    pub stats: Stats,
}

impl UdpSession {
    /// A socket for one run against `peer`, with `total` as the deadline of everything it does.
    pub fn open(
        peer: SocketAddr,
        community: Community,
        total: Duration,
        ids: Box<dyn IdSource>,
    ) -> Result<UdpSession, SnmpError> {
        let local: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().map_err(|_| SnmpError("socket"))?
        } else {
            "[::]:0".parse().map_err(|_| SnmpError("socket"))?
        };
        let socket = UdpSocket::bind(local).map_err(|_| SnmpError("socket"))?;
        let attempt = (total / (MAX_RETRIES + 1)).max(MIN_ATTEMPT);
        Ok(UdpSession {
            socket,
            peer,
            community,
            ids,
            deadline: Instant::now() + total,
            attempt,
            retries: MAX_RETRIES,
            buf: vec![0u8; RECV_BUFFER],
            stats: Stats::default(),
        })
    }

    /// Fewer retries (tests; never more than [`MAX_RETRIES`]).
    #[cfg(test)]
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries.min(MAX_RETRIES);
        self
    }

    /// The wait of one try (tests).
    #[cfg(test)]
    pub fn with_attempt(mut self, attempt: Duration) -> Self {
        self.attempt = attempt;
        self
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }
}

impl Session for UdpSession {
    fn exchange(
        &mut self,
        kind: RequestKind,
        oids: &[Oid],
        max_varbinds: usize,
    ) -> Result<Response, SnmpError> {
        let mut sent_ids: Vec<i32> = Vec::with_capacity(self.retries as usize + 1);
        let mut examined = 0usize;
        for _try in 0..=self.retries {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(SnmpError("timeout"));
            }
            let mut id = self.ids.next_id()?;
            if sent_ids.contains(&id) {
                id = self.ids.next_id()?;
                if sent_ids.contains(&id) {
                    return Err(SnmpError("rng"));
                }
            }
            let datagram = encode_request(self.community.as_bytes(), id, kind, oids)
                .map_err(|_| SnmpError("request"))?;
            sent_ids.push(id);
            self.socket
                .send_to(&datagram, self.peer)
                .map_err(|_| SnmpError("io"))?;
            self.stats.sent += 1;
            let try_end = (now + self.attempt).min(self.deadline);
            loop {
                let now = Instant::now();
                if now >= try_end {
                    break;
                }
                self.socket
                    .set_read_timeout(Some(try_end - now))
                    .map_err(|_| SnmpError("io"))?;
                match self.socket.recv_from(&mut self.buf) {
                    Ok((n, source)) => {
                        examined += 1;
                        if examined > MAX_DATAGRAMS_PER_EXCHANGE {
                            return Err(SnmpError("flood"));
                        }
                        match classify(
                            &self.buf[..n],
                            source,
                            self.peer,
                            self.community.as_bytes(),
                            &sent_ids,
                            max_varbinds,
                        ) {
                            Verdict::Accepted(response) => {
                                self.stats.accepted += 1;
                                return Ok(response);
                            }
                            Verdict::WrongSource => self.stats.wrong_source += 1,
                            Verdict::WrongId => self.stats.wrong_id += 1,
                            Verdict::Malformed => self.stats.malformed += 1,
                        }
                    }
                    Err(e) => match e.kind() {
                        ErrorKind::WouldBlock | ErrorKind::TimedOut => break,
                        ErrorKind::Interrupted => continue,
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused => {
                            return Err(SnmpError("refused"))
                        }
                        _ => return Err(SnmpError("io")),
                    },
                }
            }
        }
        Err(SnmpError("timeout"))
    }
}
