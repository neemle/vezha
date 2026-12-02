//! The two primitives of the cipher, as thin as they can be: AES-256-GCM (`ring::aead`) and HKDF-SHA-256 (`ring::hkdf`). Everything that is
//! not the primitive (the envelope, the context, the key ring, the nonce policy) is in the other files; this one is what the
//! known-answer tests run against the published vectors.
//!
//! * [`DataKey::seal`] / [`DataKey::open`] take the NONCE as an argument: `ring`'s `LessSafeKey` is the interface for a caller that
//!   makes its own nonces (here: 96 random bits from the system CSPRNG, [`crate::cipher`]); the module itself never makes one.
//! * The plaintext lives in a buffer that is wiped when the call ends ([`Zeroizing`]); the key bytes are wiped as soon as `ring` has
//!   expanded them (`ring` does not expose its own key schedule, so that copy is outside this crate's reach: stated, not hidden).

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf;
use zeroize::Zeroizing;

/// The AES-256 key length, in bytes.
pub(crate) const KEY_LEN: usize = 32;
/// The GCM nonce length, in bytes: 96 bits, the length the mode is specified for (NIST SP 800-38D, 5.2.1.1).
pub(crate) const NONCE_BYTES: usize = NONCE_LEN;
/// The GCM tag length, in bytes: the full 128 bits.
pub(crate) const TAG_BYTES: usize = 16;

/// An AES-256-GCM key, ready to seal and open.
pub(crate) struct DataKey(LessSafeKey);

impl DataKey {
    /// The key made of exactly [`KEY_LEN`] bytes; `None` for anything else.
    pub(crate) fn new(bytes: &[u8]) -> Option<DataKey> {
        if bytes.len() != KEY_LEN {
            return None;
        }
        UnboundKey::new(&AES_256_GCM, bytes)
            .ok()
            .map(|key| DataKey(LessSafeKey::new(key)))
    }

    /// `ciphertext || tag` of `plaintext` under `nonce` and the additional data `aad`.
    pub(crate) fn seal(
        &self,
        nonce: [u8; NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        let mut buffer: Zeroizing<Vec<u8>> =
            Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_BYTES));
        buffer.extend_from_slice(plaintext);
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut *buffer,
            )
            .ok()?;
        Some(buffer.to_vec())
    }

    /// The plaintext of `ciphertext || tag` under `nonce` and `aad`; `None` when the tag does not verify (or the input is too short).
    pub(crate) fn open(
        &self,
        nonce: [u8; NONCE_BYTES],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if sealed.len() < TAG_BYTES {
            return None;
        }
        let mut buffer: Zeroizing<Vec<u8>> = Zeroizing::new(sealed.to_vec());
        let plain_len = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buffer,
            )
            .ok()?
            .len();
        buffer.truncate(plain_len);
        Some(buffer)
    }
}

/// The output length of one HKDF expansion.
struct OutputLength(usize);

impl hkdf::KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA-256 (RFC 5869): extract with `salt` over `ikm`, expand with `info` into all of `out`. `None` when `out` is longer than
/// the 255 blocks the construction allows.
pub(crate) fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    let info = [info];
    prk.expand(&info, OutputLength(out.len()))
        .ok()?
        .fill(out)
        .ok()
}
