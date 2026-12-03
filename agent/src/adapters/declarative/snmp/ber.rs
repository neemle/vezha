//! The BER reader and writer of the SNMP codec (VEZHA-208 S4b), written by hand (ITU-T X.690) for the
//! small part of BER that SNMP uses, and strict about the rest.
//!
//! What the READER accepts, and refuses:
//!
//! * single-octet tags only (the high-tag-number form, low five bits all set, is refused);
//! * DEFINITE lengths only: the indefinite form (0x80) is refused, and so is a long form of more than
//!   three length octets; a declared length that is longer than the bytes that remain is refused BEFORE
//!   anything is allocated or read (the cheapest allocation bomb is a length that lies);
//! * a nesting depth of at most [`MAX_DEPTH`] ([`Reader::enter`] counts it: an SNMP message is a
//!   fixed shape of four levels, so a deeper one is not an SNMP message);
//! * a whole message of at most [`MAX_MESSAGE_BYTES`] (the largest UDP payload, 65,507 octets);
//! * INTEGER content of 1 to 8 octets (a signed value) or, for the unsigned application types, of the
//!   octets the type allows plus the one zero octet that keeps a high bit from reading as a sign;
//!   an empty INTEGER, or a negative one where the type is unsigned, is refused.
//!
//! Nothing here holds state beyond the position in a slice, and a parse error is a fixed class
//! ([`BerError`]), never any of the bytes read.

/// The largest SNMP message: the largest UDP payload over IPv4 (65,535 - 20 - 8 = 65,507).
pub const MAX_MESSAGE_BYTES: usize = 65_507;
/// message > PDU > variable-bindings > variable-binding > value: four, plus one for the slack of a
/// wrapper a later codec needs.
pub const MAX_DEPTH: usize = 5;
/// Length octets after the 0x8n marker that a reader will follow (3 = 16 MiB, far over the limit).
const MAX_LENGTH_OCTETS: usize = 3;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;

/// Why a message was refused: a fixed class, never a byte of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerError(pub &'static str);

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            depth: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    /// The next TLV: its tag and its content, a slice of the input (nothing is copied).
    pub fn read(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        let rest = &self.buf[self.pos..];
        let (&tag, rest) = rest.split_first().ok_or(BerError("truncated"))?;
        if tag & 0x1f == 0x1f {
            return Err(BerError("high_tag"));
        }
        let (&first, rest) = rest.split_first().ok_or(BerError("truncated"))?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else if first == 0x80 {
            return Err(BerError("indefinite_length"));
        } else {
            let n = usize::from(first & 0x7f);
            if n > MAX_LENGTH_OCTETS {
                return Err(BerError("long_length"));
            }
            if rest.len() < n {
                return Err(BerError("truncated"));
            }
            let mut len = 0usize;
            for &b in &rest[..n] {
                len = (len << 8) | usize::from(b);
            }
            (len, 2 + n)
        };
        let start = self.pos + header;
        // the declared length against the bytes that are there, before anything else
        if len > self.buf.len() - start {
            return Err(BerError("truncated"));
        }
        self.pos = start + len;
        Ok((tag, &self.buf[start..start + len]))
    }

    pub fn read_expect(&mut self, tag: u8) -> Result<&'a [u8], BerError> {
        let (t, content) = self.read()?;
        if t == tag {
            Ok(content)
        } else {
            Err(BerError("unexpected_tag"))
        }
    }

    /// Descend into a constructed value of `tag`: a reader over its content, one level deeper.
    pub fn enter(&mut self, tag: u8) -> Result<Reader<'a>, BerError> {
        let content = self.read_expect(tag)?;
        if self.depth + 1 > MAX_DEPTH {
            return Err(BerError("depth"));
        }
        Ok(Reader {
            buf: content,
            pos: 0,
            depth: self.depth + 1,
        })
    }

    /// The reader was read to its end: bytes after the last value are an error (a message is exactly
    /// one datagram, a sequence exactly its items).
    pub fn finish(&self) -> Result<(), BerError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(BerError("trailing_bytes"))
        }
    }
}

/// A signed INTEGER of 1 to 8 content octets.
pub fn int_value(content: &[u8]) -> Result<i64, BerError> {
    if content.is_empty() || content.len() > 8 {
        return Err(BerError("integer"));
    }
    let mut v: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in content {
        v = (v << 8) | i64::from(b);
    }
    Ok(v)
}

/// An unsigned value of at most `max_octets` significant octets (a Counter32, Gauge32 or TimeTicks is 4,
/// a Counter64 is 8): one leading zero octet is allowed on top of them, a high bit without it is a
/// negative number and refused.
pub fn uint_value(content: &[u8], max_octets: usize) -> Result<u64, BerError> {
    if content.is_empty() || content.len() > max_octets + 1 {
        return Err(BerError("integer"));
    }
    if content[0] & 0x80 != 0 {
        return Err(BerError("integer"));
    }
    let significant: &[u8] = {
        let skip = content.iter().take_while(|b| **b == 0).count();
        // keep one octet of an all-zero value
        &content[skip.min(content.len() - 1)..]
    };
    if significant.len() > max_octets {
        return Err(BerError("integer"));
    }
    let mut v: u64 = 0;
    for &b in significant {
        v = (v << 8) | u64::from(b);
    }
    Ok(v)
}

// ---- writing ------------------------------------------------------------------------------------------

/// The octets of a definite length.
pub fn length_octets(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

/// One TLV. A value longer than the largest message is refused (nothing here builds more).
pub fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, BerError> {
    if content.len() > MAX_MESSAGE_BYTES {
        return Err(BerError("too_large"));
    }
    let len = length_octets(content.len());
    let mut out = Vec::with_capacity(1 + len.len() + content.len());
    out.push(tag);
    out.extend_from_slice(&len);
    out.extend_from_slice(content);
    Ok(out)
}

/// The minimal two's-complement content octets of a signed integer.
pub fn int_content(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let redundant = (bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    bytes[start..].to_vec()
}

#[cfg(test)]
pub fn uint_content(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = Vec::new();
    if bytes[skip] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&bytes[skip..]);
    out
}
