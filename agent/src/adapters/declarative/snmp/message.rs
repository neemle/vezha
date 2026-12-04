//! The SNMPv2c message (VEZHA-208 S4b): a request the agent sends and the response it accepts, per
//! RFC 3416 (protocol operations), RFC 3584 / RFC 1901 (the community-based message, version 1 = v2c)
//! and RFC 2578 section 7.1 (the value types).
//!
//! ```text
//! Message   ::= SEQUENCE { version INTEGER (1), community OCTET STRING, data PDUs }
//! PDU       ::= [tag] IMPLICIT SEQUENCE { request-id INTEGER, error-status INTEGER,
//!                                        error-index INTEGER, variable-bindings SEQUENCE OF VarBind }
//! (GetBulkRequest: the two integers after request-id are non-repeaters and max-repetitions)
//! ```
//!
//! THE REQUESTS THIS CODE CAN BUILD are the closed enum [`RequestKind`]: GetRequest, GetNextRequest
//! and GetBulkRequest. There is no write operation anywhere in the codec: no tag for one, no variant,
//! no encoder and no value type to carry one (a request's variable bindings carry NULL, never a
//! value), so the agent cannot change a device even by a bug; a test reads this file's text for
//! it. THE ONLY MESSAGE THIS CODE ACCEPTS is a GetResponse (tag 0xA2) of version 1 that echoes the
//! community: a Report, a trap, an inform, a request, anything else is refused by tag before its
//! content is read.
//!
//! Bounds: at most [`MAX_REQUEST_VARBINDS`] bindings and [`MAX_REQUEST_BYTES`] octets in a request, a
//! response of at most 65,507 octets and at most the number of bindings the caller asks for (an agent
//! that sends more is not answering the question), request-id, error-status and error-index as the
//! RFC ranges say, INTEGER values within 32 bits, counters within their widths.

use super::ber::{
    int_content, int_value, tlv, uint_value, BerError, Reader, MAX_MESSAGE_BYTES, TAG_INTEGER,
    TAG_NULL, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
};
use super::oid::Oid;

pub const VERSION_2C: i64 = 1;
/// A request is kept under what one Ethernet frame carries (1500 - 20 - 8, with room).
pub const MAX_REQUEST_BYTES: usize = 1400;
pub const MAX_REQUEST_VARBINDS: usize = 32;
pub const MAX_COMMUNITY_BYTES: usize = 255;
/// The largest error-status of RFC 3416 (inconsistentName = 18).
pub const MAX_ERROR_STATUS: i64 = 18;

const TAG_GET: u8 = 0xA0;
const TAG_GET_NEXT: u8 = 0xA1;
const TAG_RESPONSE: u8 = 0xA2;
const TAG_GET_BULK: u8 = 0xA5;

const TAG_IP_ADDRESS: u8 = 0x40;
const TAG_COUNTER32: u8 = 0x41;
const TAG_GAUGE32: u8 = 0x42;
const TAG_TIME_TICKS: u8 = 0x43;
const TAG_OPAQUE: u8 = 0x44;
const TAG_COUNTER64: u8 = 0x46;
const TAG_NO_SUCH_OBJECT: u8 = 0x80;
const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
const TAG_END_OF_MIB_VIEW: u8 = 0x82;

/// The operations of the read-only side of RFC 3416 section 4.2. This enum is closed on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Get,
    GetNext,
    /// `non_repeaters` leading bindings are read as GetNext, the others `max_repetitions` times.
    GetBulk {
        non_repeaters: u32,
        max_repetitions: u32,
    },
}

/// A value of a variable binding (RFC 2578 section 7.1, RFC 3416 section 3 for the exceptions).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Integer(i32),
    OctetString(Vec<u8>),
    Null,
    ObjectId(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    /// `noSuchObject`, `noSuchInstance` and `endOfMibView`: the agent has no value for the name.
    pub fn is_exception(&self) -> bool {
        matches!(
            self,
            Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VarBind {
    pub name: Oid,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub request_id: i32,
    /// RFC 3416 error-status, 0 (noError) to 18.
    pub error_status: u8,
    /// 1-based index of the binding the error is about; 0 when there is none.
    pub error_index: u32,
    pub varbinds: Vec<VarBind>,
}

pub const ERR_NO_ERROR: u8 = 0;
pub const ERR_TOO_BIG: u8 = 1;
pub const ERR_NO_SUCH_NAME: u8 = 2;

/// A GetRequest, GetNextRequest or GetBulkRequest message of version 2c.
pub fn encode_request(
    community: &[u8],
    request_id: i32,
    kind: RequestKind,
    oids: &[Oid],
) -> Result<Vec<u8>, BerError> {
    if community.is_empty() || community.len() > MAX_COMMUNITY_BYTES {
        return Err(BerError("community"));
    }
    if oids.is_empty() || oids.len() > MAX_REQUEST_VARBINDS {
        return Err(BerError("varbinds"));
    }
    let (tag, second, third) = match kind {
        RequestKind::Get => (TAG_GET, 0i64, 0i64),
        RequestKind::GetNext => (TAG_GET_NEXT, 0, 0),
        RequestKind::GetBulk {
            non_repeaters,
            max_repetitions,
        } => {
            if non_repeaters as usize > oids.len() || max_repetitions > 0x7fff {
                return Err(BerError("bulk_parameters"));
            }
            (
                TAG_GET_BULK,
                i64::from(non_repeaters),
                i64::from(max_repetitions),
            )
        }
    };
    let mut bindings = Vec::new();
    for oid in oids {
        let name = tlv(TAG_OID, &oid.encode_content())?;
        let null = tlv(TAG_NULL, &[])?;
        let mut vb = name;
        vb.extend_from_slice(&null);
        bindings.extend_from_slice(&tlv(TAG_SEQUENCE, &vb)?);
    }
    let mut pdu = tlv(TAG_INTEGER, &int_content(i64::from(request_id)))?;
    pdu.extend_from_slice(&tlv(TAG_INTEGER, &int_content(second))?);
    pdu.extend_from_slice(&tlv(TAG_INTEGER, &int_content(third))?);
    pdu.extend_from_slice(&tlv(TAG_SEQUENCE, &bindings)?);
    let mut message = tlv(TAG_INTEGER, &int_content(VERSION_2C))?;
    message.extend_from_slice(&tlv(TAG_OCTET_STRING, community)?);
    message.extend_from_slice(&tlv(tag, &pdu)?);
    let out = tlv(TAG_SEQUENCE, &message)?;
    if out.len() > MAX_REQUEST_BYTES {
        return Err(BerError("request_too_large"));
    }
    Ok(out)
}

/// Read a datagram as the response to one of our requests. `community` is the community that was sent
/// (the response must echo it), `max_varbinds` the most bindings the question allows.
///
/// The order of the checks is the order of the message: size, outer SEQUENCE, version, community, then
/// the TAG of the PDU (a Report, trap, inform, write or request PDU stops here, unread), and only then
/// the numbers and the bindings.
pub fn decode_response(
    datagram: &[u8],
    community: &[u8],
    max_varbinds: usize,
) -> Result<Response, BerError> {
    if datagram.len() > MAX_MESSAGE_BYTES {
        return Err(BerError("message_too_large"));
    }
    let mut top = Reader::new(datagram);
    let mut message = top.enter(TAG_SEQUENCE)?;
    top.finish()?;
    let version = int_value(message.read_expect(TAG_INTEGER)?)?;
    if version != VERSION_2C {
        return Err(BerError("version"));
    }
    if message.read_expect(TAG_OCTET_STRING)? != community {
        return Err(BerError("community"));
    }
    match message.peek_tag() {
        Some(TAG_RESPONSE) => {}
        Some(_) => return Err(BerError("pdu_type")),
        None => return Err(BerError("truncated")),
    }
    let mut pdu = message.enter(TAG_RESPONSE)?;
    message.finish()?;
    let request_id = int_value(pdu.read_expect(TAG_INTEGER)?)?;
    let request_id = i32::try_from(request_id).map_err(|_| BerError("request_id"))?;
    let error_status = int_value(pdu.read_expect(TAG_INTEGER)?)?;
    if !(0..=MAX_ERROR_STATUS).contains(&error_status) {
        return Err(BerError("error_status"));
    }
    let error_index = int_value(pdu.read_expect(TAG_INTEGER)?)?;
    if error_index < 0 || error_index > i64::from(i32::MAX) {
        return Err(BerError("error_index"));
    }
    let mut list = pdu.enter(TAG_SEQUENCE)?;
    pdu.finish()?;
    let mut varbinds = Vec::new();
    while !list.is_empty() {
        if varbinds.len() >= max_varbinds {
            return Err(BerError("too_many_varbinds"));
        }
        let mut vb = list.enter(TAG_SEQUENCE)?;
        let name = Oid::decode_content(vb.read_expect(TAG_OID)?).map_err(|_| BerError("oid"))?;
        let value = read_value(&mut vb)?;
        vb.finish()?;
        varbinds.push(VarBind { name, value });
    }
    if error_index as usize > varbinds.len() {
        return Err(BerError("error_index"));
    }
    Ok(Response {
        request_id,
        error_status: error_status as u8,
        error_index: error_index as u32,
        varbinds,
    })
}

fn read_value(vb: &mut Reader<'_>) -> Result<Value, BerError> {
    let (tag, content) = vb.read()?;
    Ok(match tag {
        TAG_INTEGER => {
            let v = int_value(content)?;
            Value::Integer(i32::try_from(v).map_err(|_| BerError("integer"))?)
        }
        TAG_OCTET_STRING => Value::OctetString(content.to_vec()),
        TAG_NULL if content.is_empty() => Value::Null,
        TAG_OID => Value::ObjectId(Oid::decode_content(content).map_err(|_| BerError("oid"))?),
        TAG_IP_ADDRESS => {
            let octets: [u8; 4] = content.try_into().map_err(|_| BerError("ip_address"))?;
            Value::IpAddress(octets)
        }
        TAG_COUNTER32 => Value::Counter32(uint_value(content, 4)? as u32),
        TAG_GAUGE32 => Value::Gauge32(uint_value(content, 4)? as u32),
        TAG_TIME_TICKS => Value::TimeTicks(uint_value(content, 4)? as u32),
        TAG_OPAQUE => Value::Opaque(content.to_vec()),
        TAG_COUNTER64 => Value::Counter64(uint_value(content, 8)?),
        TAG_NO_SUCH_OBJECT if content.is_empty() => Value::NoSuchObject,
        TAG_NO_SUCH_INSTANCE if content.is_empty() => Value::NoSuchInstance,
        TAG_END_OF_MIB_VIEW if content.is_empty() => Value::EndOfMibView,
        _ => return Err(BerError("value_type")),
    })
}
