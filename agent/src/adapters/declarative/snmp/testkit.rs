//! Test support of the SNMP source (VEZHA-208 S4b): a minimal SNMP agent written for tests (GET,
//! GETNEXT and GETBULK over a small in-memory MIB, answering as RFC 3416 section 4.2 says), an in-memory
//! [`Session`] over it, a UDP fake agent whose behaviour a test scripts (slow, silent, hostile), and
//! builders of responses that do not share code with the production decoder (they use the BER writer's
//! primitives only). Test code only.

use std::collections::{BTreeMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use super::ber::{
    int_content, int_value, tlv, uint_content, Reader, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID,
    TAG_SEQUENCE,
};
use super::message::{decode_response, encode_request, RequestKind, Response, Value, VarBind};
use super::oid::Oid;
use super::transport::{IdSource, Session, SnmpError};

pub fn oid(text: &str) -> Oid {
    Oid::parse(text).unwrap_or_else(|e| panic!("{text}: {}", e.0))
}

pub fn s(text: &str) -> Value {
    Value::OctetString(text.as_bytes().to_vec())
}

// ---- the MIB and the agent logic -----------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Mib {
    pub entries: BTreeMap<Oid, Value>,
}

impl Mib {
    pub fn new() -> Mib {
        Mib::default()
    }

    pub fn set(&mut self, name: &str, value: Value) -> &mut Self {
        self.entries.insert(oid(name), value);
        self
    }

    pub fn with(mut self, name: &str, value: Value) -> Self {
        self.set(name, value);
        self
    }

    pub fn next_after(&self, name: &Oid) -> Option<(&Oid, &Value)> {
        self.entries
            .range((Bound::Excluded(name), Bound::Unbounded))
            .next()
    }
}

/// A request as the fake agent reads it (written for tests, on the BER reader).
#[derive(Debug, Clone)]
pub struct Parsed {
    pub version: i64,
    pub community: Vec<u8>,
    pub tag: u8,
    pub request_id: i32,
    /// error-status of a Get/GetNext, non-repeaters of a GetBulk
    pub first: i64,
    /// error-index of a Get/GetNext, max-repetitions of a GetBulk
    pub second: i64,
    pub oids: Vec<Oid>,
}

pub fn parse_request(datagram: &[u8]) -> Option<Parsed> {
    let mut top = Reader::new(datagram);
    let mut message = top.enter(TAG_SEQUENCE).ok()?;
    let version = int_value(message.read_expect(TAG_INTEGER).ok()?).ok()?;
    let community = message.read_expect(TAG_OCTET_STRING).ok()?.to_vec();
    let tag = message.peek_tag()?;
    let mut pdu = message.enter(tag).ok()?;
    let request_id = int_value(pdu.read_expect(TAG_INTEGER).ok()?).ok()? as i32;
    let first = int_value(pdu.read_expect(TAG_INTEGER).ok()?).ok()?;
    let second = int_value(pdu.read_expect(TAG_INTEGER).ok()?).ok()?;
    let mut list = pdu.enter(TAG_SEQUENCE).ok()?;
    let mut oids = Vec::new();
    while !list.is_empty() {
        let mut vb = list.enter(TAG_SEQUENCE).ok()?;
        oids.push(Oid::decode_content(vb.read_expect(TAG_OID).ok()?).ok()?);
    }
    Some(Parsed {
        version,
        community,
        tag,
        request_id,
        first,
        second,
        oids,
    })
}

fn value_tlv(value: &Value) -> Option<Vec<u8>> {
    let r = |t: u8, c: &[u8]| tlv(t, c).ok();
    match value {
        Value::Integer(v) => r(0x02, &int_content(i64::from(*v))),
        Value::OctetString(b) => r(0x04, b),
        Value::Null => r(0x05, &[]),
        Value::ObjectId(o) => r(0x06, &o.encode_content()),
        Value::IpAddress(o) => r(0x40, o),
        Value::Counter32(v) => r(0x41, &uint_content(u64::from(*v))),
        Value::Gauge32(v) => r(0x42, &uint_content(u64::from(*v))),
        Value::TimeTicks(v) => r(0x43, &uint_content(u64::from(*v))),
        Value::Opaque(b) => r(0x44, b),
        Value::Counter64(v) => r(0x46, &uint_content(*v)),
        Value::NoSuchObject => r(0x80, &[]),
        Value::NoSuchInstance => r(0x81, &[]),
        Value::EndOfMibView => r(0x82, &[]),
    }
}

/// A GetResponse message, built independently of the production code.
pub fn encode_response(
    community: &[u8],
    request_id: i32,
    status: u8,
    index: u32,
    varbinds: &[VarBind],
) -> Vec<u8> {
    try_encode_response(community, request_id, status, index, varbinds)
        .expect("a message the writer can build")
}

/// `None` when a part is longer than the largest message.
pub fn try_encode_response(
    community: &[u8],
    request_id: i32,
    status: u8,
    index: u32,
    varbinds: &[VarBind],
) -> Option<Vec<u8>> {
    let mut list = Vec::new();
    for vb in varbinds {
        let mut one = tlv(TAG_OID, &vb.name.encode_content()).ok()?;
        one.extend_from_slice(&value_tlv(&vb.value)?);
        list.extend_from_slice(&tlv(TAG_SEQUENCE, &one).ok()?);
    }
    let mut pdu = tlv(TAG_INTEGER, &int_content(i64::from(request_id))).ok()?;
    pdu.extend_from_slice(&tlv(TAG_INTEGER, &int_content(i64::from(status))).ok()?);
    pdu.extend_from_slice(&tlv(TAG_INTEGER, &int_content(i64::from(index))).ok()?);
    pdu.extend_from_slice(&tlv(TAG_SEQUENCE, &list).ok()?);
    let mut message = tlv(TAG_INTEGER, &int_content(1)).ok()?;
    message.extend_from_slice(&tlv(TAG_OCTET_STRING, community).ok()?);
    message.extend_from_slice(&tlv(0xA2, &pdu).ok()?);
    tlv(TAG_SEQUENCE, &message).ok()
}

/// The agent: answers a parsed request from `mib`.
#[derive(Clone)]
pub struct Responder {
    pub mib: Arc<Mutex<Mib>>,
    pub community: Vec<u8>,
    /// A response longer than this becomes a tooBig answer.
    pub max_size: Option<usize>,
}

impl Responder {
    pub fn new(mib: Mib, community: &str) -> Responder {
        Responder {
            mib: Arc::new(Mutex::new(mib)),
            community: community.as_bytes().to_vec(),
            max_size: None,
        }
    }

    pub fn varbinds(&self, req: &Parsed) -> Vec<VarBind> {
        let mib = self.mib.lock().unwrap();
        let next = |o: &Oid| match mib.next_after(o) {
            Some((n, v)) => VarBind {
                name: n.clone(),
                value: v.clone(),
            },
            None => VarBind {
                name: o.clone(),
                value: Value::EndOfMibView,
            },
        };
        match req.tag {
            0xA0 => req
                .oids
                .iter()
                .map(|o| VarBind {
                    name: o.clone(),
                    value: mib.entries.get(o).cloned().unwrap_or(Value::NoSuchInstance),
                })
                .collect(),
            0xA1 => req.oids.iter().map(next).collect(),
            0xA5 => {
                let n = (req.first.max(0) as usize).min(req.oids.len());
                let mut out: Vec<VarBind> = req.oids[..n].iter().map(next).collect();
                let mut current: Vec<Oid> = req.oids[n..].to_vec();
                for _ in 0..req.second.max(0) {
                    if current.is_empty() {
                        break;
                    }
                    let mut all_end = true;
                    for cur in current.iter_mut() {
                        let vb = next(cur);
                        if vb.value != Value::EndOfMibView {
                            all_end = false;
                        }
                        *cur = vb.name.clone();
                        out.push(vb);
                    }
                    if all_end {
                        break;
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }

    pub fn answer(&self, req: &Parsed) -> Option<Vec<u8>> {
        if req.version != 1 || req.community != self.community {
            return None;
        }
        let vbs = self.varbinds(req);
        let bytes = encode_response(&self.community, req.request_id, 0, 0, &vbs);
        if self.max_size.is_some_and(|m| bytes.len() > m) {
            return Some(encode_response(&self.community, req.request_id, 1, 0, &[]));
        }
        Some(bytes)
    }
}

// ---- an in-memory session --------------------------------------------------------------------------------

type Tamper = Box<dyn FnMut(usize, &mut Response)>;

/// A [`Session`] that goes through the production request encoder and response decoder with the
/// responder in between (no socket).
pub struct MibSession {
    pub responder: Responder,
    pub requests: Vec<(RequestKind, usize)>,
    pub tamper: Option<Tamper>,
    next_id: i32,
}

impl MibSession {
    pub fn new(mib: Mib) -> MibSession {
        MibSession {
            responder: Responder::new(mib, "public"),
            requests: Vec::new(),
            tamper: None,
            next_id: 100,
        }
    }

    pub fn tampering(mut self, f: impl FnMut(usize, &mut Response) + 'static) -> Self {
        self.tamper = Some(Box::new(f));
        self
    }

    pub fn max_size(mut self, n: usize) -> Self {
        self.responder.max_size = Some(n);
        self
    }
}

impl Session for MibSession {
    fn exchange(
        &mut self,
        kind: RequestKind,
        oids: &[Oid],
        max_varbinds: usize,
    ) -> Result<Response, SnmpError> {
        self.next_id += 1;
        self.requests.push((kind, oids.len()));
        let n = self.requests.len();
        let wire = encode_request(b"public", self.next_id, kind, oids)
            .map_err(|_| SnmpError("request"))?;
        let parsed =
            parse_request(&wire).expect("the production encoder writes a parsable request");
        let answer = self.responder.answer(&parsed).ok_or(SnmpError("timeout"))?;
        let mut response =
            decode_response(&answer, b"public", max_varbinds).map_err(|_| SnmpError("response"))?;
        if let Some(t) = self.tamper.as_mut() {
            t(n, &mut response);
        }
        Ok(response)
    }
}

pub struct FixedIds(pub VecDeque<i32>);

impl IdSource for FixedIds {
    fn next_id(&mut self) -> Result<i32, SnmpError> {
        self.0.pop_front().ok_or(SnmpError("rng"))
    }
}

// ---- a UDP agent a test scripts ---------------------------------------------------------------------------

type Handler = Box<dyn Fn(&[u8], &UdpSocket, SocketAddr) + Send + Sync>;

pub struct FakeAgent {
    pub addr: SocketAddr,
    pub received: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeAgent {
    /// An agent on a loopback port; `handler` gets every datagram, the agent's socket and the source.
    pub fn start(handler: impl Fn(&[u8], &UdpSocket, SocketAddr) + Send + Sync + 'static) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Handler = Box::new(handler);
        let (r, st) = (Arc::clone(&received), Arc::clone(&stop));
        let handle = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            while !st.load(Ordering::Acquire) {
                if let Ok((n, src)) = socket.recv_from(&mut buf) {
                    r.lock().unwrap().push(buf[..n].to_vec());
                    handler(&buf[..n], &socket, src);
                }
            }
        });
        FakeAgent {
            addr,
            received,
            stop,
            handle: Some(handle),
        }
    }

    /// An agent that answers from a responder, as a device would.
    pub fn serving(responder: Responder) -> Self {
        Self::start(move |datagram, socket, src| {
            if let Some(parsed) = parse_request(datagram) {
                if let Some(answer) = responder.answer(&parsed) {
                    let _ = socket.send_to(&answer, src);
                }
            }
        })
    }

    pub fn requests(&self) -> Vec<Parsed> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter_map(|d| parse_request(d))
            .collect()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---- files ---------------------------------------------------------------------------------------------------

/// A community file with mode 0600 in `dir`; its path.
pub fn community_file(dir: &std::path::Path, secret: &str) -> String {
    let path = dir.join("community");
    std::fs::write(&path, format!("{secret}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_string_lossy().to_string()
}

/// The binding of a collector against `addr`, as TOML.
pub fn binding_toml(addr: SocketAddr, file: &str, extra: &str) -> String {
    format!(
        "enabled = true\ntarget = \"{addr}\"\ninterval_secs = 10\ntimeout_secs = 2\nsnmp = {{ community_file = \"{file}\" }}\n{extra}\n"
    )
}
