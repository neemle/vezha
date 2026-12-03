//! Object identifiers (VEZHA-208 S4b): the text form (`1.3.6.1.2.1.1.1.0`), the ordering SNMP walks
//! use, and the BER content form (ITU-T X.690 section 8.19; RFC 2578 section 3.5 for the limits).
//!
//! Limits, all enforced when an [`Oid`] is made, so that no other code has to check them: 2 to 128
//! sub-identifiers (RFC 3416 / RFC 2578: at most 128), each at most 2^32 - 1, the first at most 2 and,
//! when the first is 0 or 1, the second at most 39 (X.690 8.19.4 packs the two into one number).

use std::fmt;

pub const MIN_SUBIDS: usize = 2;
pub const MAX_SUBIDS: usize = 128;
/// The longest text of an OID that is read (a definition's OIDs are far shorter).
pub const MAX_TEXT_BYTES: usize = 1024;
/// The longest BER content of an OID: 128 sub-identifiers of at most 5 octets.
pub const MAX_CONTENT_BYTES: usize = MAX_SUBIDS * 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidError(pub &'static str);

/// An object identifier. Ordering is the lexicographic order of the sub-identifiers as numbers: the
/// order an agent walks its tree in.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(Vec<u32>);

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{s}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

impl Oid {
    pub fn from_subids(subids: Vec<u32>) -> Result<Oid, OidError> {
        if subids.len() < MIN_SUBIDS {
            return Err(OidError("an OID has at least two sub-identifiers"));
        }
        if subids.len() > MAX_SUBIDS {
            return Err(OidError("an OID has at most 128 sub-identifiers"));
        }
        if subids[0] > 2 {
            return Err(OidError("the first sub-identifier of an OID is 0, 1 or 2"));
        }
        if subids[0] < 2 && subids[1] > 39 {
            return Err(OidError(
                "the second sub-identifier is at most 39 under 0 and 1",
            ));
        }
        Ok(Oid(subids))
    }

    /// `1.3.6.1.2.1.1.1.0`, with or without a leading dot.
    pub fn parse(text: &str) -> Result<Oid, OidError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(OidError("an OID text is longer than 1024 bytes"));
        }
        let body = text.strip_prefix('.').unwrap_or(text);
        if body.is_empty() {
            return Err(OidError("an OID is empty"));
        }
        let mut subids = Vec::new();
        for part in body.split('.') {
            if part.is_empty()
                || part.len() > 10
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return Err(OidError(
                    "an OID is numbers separated by dots, no leading zeros",
                ));
            }
            let n: u32 = part
                .parse()
                .map_err(|_| OidError("a sub-identifier is over 4294967295"))?;
            if subids.len() >= MAX_SUBIDS {
                return Err(OidError("an OID has at most 128 sub-identifiers"));
            }
            subids.push(n);
        }
        Oid::from_subids(subids)
    }

    #[cfg(test)]
    pub fn subids(&self) -> &[u32] {
        &self.0
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// The sub-identifiers after `base`, when `self` is strictly below it (a table instance below its
    /// column), `None` for `base` itself and for anything not under it.
    pub fn suffix_after(&self, base: &Oid) -> Option<&[u32]> {
        (self.0.len() > base.0.len() && self.starts_with(base)).then(|| &self.0[base.0.len()..])
    }

    /// This OID with one more sub-identifier (None past the 128 limit).
    #[cfg(test)]
    pub fn child(&self, sub: u32) -> Option<Oid> {
        (self.0.len() < MAX_SUBIDS).then(|| {
            let mut v = self.0.clone();
            v.push(sub);
            Oid(v)
        })
    }

    /// The BER content octets (no tag, no length).
    pub fn encode_content(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0.len() + 4);
        let first = u64::from(self.0[0]) * 40 + u64::from(self.0[1]);
        put_base128(&mut out, first);
        for &s in &self.0[2..] {
            put_base128(&mut out, u64::from(s));
        }
        out
    }

    /// Read BER content octets. Strict: sub-identifiers of at most 5 octets that fit in 32 bits, no
    /// padding octet (0x80) at the front of a sub-identifier, no sub-identifier cut short, at most 128.
    pub fn decode_content(content: &[u8]) -> Result<Oid, OidError> {
        if content.is_empty() {
            return Err(OidError("an OID with no content"));
        }
        if content.len() > MAX_CONTENT_BYTES {
            return Err(OidError("an OID content that is too long"));
        }
        let mut subids: Vec<u32> = Vec::with_capacity(content.len().min(MAX_SUBIDS) + 1);
        let mut value: u64 = 0;
        let mut octets = 0usize;
        let mut at_start = true;
        for &b in content {
            if at_start && b == 0x80 {
                return Err(OidError("a sub-identifier padded with a leading 0x80"));
            }
            at_start = false;
            octets += 1;
            if octets > 5 {
                return Err(OidError("a sub-identifier of more than 5 octets"));
            }
            value = (value << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                if subids.is_empty() {
                    // the first number carries two sub-identifiers (X.690 8.19.4)
                    let (a, second) = if value < 40 {
                        (0u32, value)
                    } else if value < 80 {
                        (1u32, value - 40)
                    } else {
                        (2u32, value - 80)
                    };
                    let second = u32::try_from(second)
                        .map_err(|_| OidError("a sub-identifier over 4294967295"))?;
                    subids.push(a);
                    subids.push(second);
                } else {
                    let v = u32::try_from(value)
                        .map_err(|_| OidError("a sub-identifier over 4294967295"))?;
                    if subids.len() >= MAX_SUBIDS {
                        return Err(OidError("an OID has at most 128 sub-identifiers"));
                    }
                    subids.push(v);
                }
                value = 0;
                octets = 0;
                at_start = true;
            }
        }
        if octets != 0 {
            return Err(OidError("an OID whose last sub-identifier is cut short"));
        }
        Oid::from_subids(subids)
    }
}

fn put_base128(out: &mut Vec<u8>, mut v: u64) {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    loop {
        tmp[n] = (v & 0x7f) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        out.push(tmp[n] | if n > 0 { 0x80 } else { 0 });
    }
}
