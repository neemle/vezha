//! Known-answer tests of the two primitives, against PUBLISHED vectors (rulebook 810.1.3): the vectors were not made by this crate or by
//! `ring`, so a primitive that is wired wrongly (a nonce or an AAD in the wrong place, a tag cut, a key that is not the key) is red here.
//!
//! * AES-256-GCM: the test cases 13 to 16 of Appendix B of "The Galois/Counter Mode of Operation (GCM)" by D. McGrew and J. Viega
//!   (2005, the specification NIST SP 800-38D standardises: the AES-256 cases with the empty message, one zero block, a 64-byte
//!   message, and a 60-byte message with 20 bytes of additional data).
//! * HKDF-SHA-256: the test cases 1, 2 and 3 of Appendix A of RFC 5869 (a basic case, long inputs, and no salt and no info).

use crate::aead::{DataKey, hkdf_sha256};

pub(crate) fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    assert!(text.len().is_multiple_of(2), "an even number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("a hex digit"))
        .collect()
}

struct Gcm {
    name: &'static str,
    key: &'static str,
    iv: &'static str,
    aad: &'static str,
    plain: &'static str,
    cipher: &'static str,
    tag: &'static str,
}

const GCM_VECTORS: &[Gcm] = &[
    Gcm {
        name: "GCM spec test case 13 (empty message)",
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        aad: "",
        plain: "",
        cipher: "",
        tag: "530f8afbc74536b9a963b4f1c4cb738b",
    },
    Gcm {
        name: "GCM spec test case 14 (one zero block)",
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        aad: "",
        plain: "00000000000000000000000000000000",
        cipher: "cea7403d4d606b6e074ec5d3baf39d18",
        tag: "d0d1c8a799996bf0265b98b5d48ab919",
    },
    Gcm {
        name: "GCM spec test case 15 (64 bytes, no additional data)",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        iv: "cafebabefacedbaddecaf888",
        aad: "",
        plain: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        cipher: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        tag: "b094dac5d93471bdec1a502270e3cc6c",
    },
    Gcm {
        name: "GCM spec test case 16 (60 bytes, 20 bytes of additional data)",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        iv: "cafebabefacedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        plain: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        cipher: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        tag: "76fc6ece0f4e1768cddf8853bb2d551b",
    },
];

fn nonce_of(text: &str) -> [u8; 12] {
    hex(text).try_into().expect("a 96-bit nonce")
}

#[test]
fn aes_256_gcm_seals_to_the_published_ciphertext_and_tag() {
    for v in GCM_VECTORS {
        let key = DataKey::new(&hex(v.key)).expect("a 256-bit key");
        let sealed = key
            .seal(nonce_of(v.iv), &hex(v.aad), &hex(v.plain))
            .expect("seal");
        let mut want = hex(v.cipher);
        want.extend(hex(v.tag));
        assert_eq!(sealed, want, "{}: ciphertext || tag", v.name);
    }
}

#[test]
fn aes_256_gcm_opens_the_published_vectors_and_refuses_each_change_of_them() {
    for v in GCM_VECTORS {
        let key = DataKey::new(&hex(v.key)).expect("a 256-bit key");
        let mut sealed = hex(v.cipher);
        sealed.extend(hex(v.tag));
        let plain = key
            .open(nonce_of(v.iv), &hex(v.aad), &sealed)
            .unwrap_or_else(|| panic!("{}: opens", v.name));
        assert_eq!(&plain[..], &hex(v.plain)[..], "{}: plaintext", v.name);

        // every single-bit change of the ciphertext, the tag, the nonce, the additional data is refused
        for at in 0..sealed.len() {
            for bit in 0..8 {
                let mut broken = sealed.clone();
                broken[at] ^= 1 << bit;
                assert!(
                    key.open(nonce_of(v.iv), &hex(v.aad), &broken).is_none(),
                    "{}: a flipped bit {bit} of byte {at} opens",
                    v.name
                );
            }
        }
        let mut other_nonce = nonce_of(v.iv);
        other_nonce[0] ^= 1;
        assert!(
            key.open(other_nonce, &hex(v.aad), &sealed).is_none(),
            "{}: another nonce opens",
            v.name
        );
        let mut other_aad = hex(v.aad);
        other_aad.push(0);
        assert!(
            key.open(nonce_of(v.iv), &other_aad, &sealed).is_none(),
            "{}: other additional data open",
            v.name
        );
        assert!(
            key.open(nonce_of(v.iv), &hex(v.aad), &sealed[..sealed.len() - 1])
                .is_none(),
            "{}: a cut tag opens",
            v.name
        );
    }
}

#[test]
fn a_key_that_is_not_256_bits_is_not_a_key() {
    for length in [0usize, 1, 16, 24, 31, 33, 64] {
        assert!(
            DataKey::new(&vec![7u8; length]).is_none(),
            "a key of {length} bytes"
        );
    }
    assert!(DataKey::new(&[7u8; 32]).is_some());
}

struct Hkdf {
    name: &'static str,
    ikm: &'static str,
    salt: &'static str,
    info: &'static str,
    okm: &'static str,
}

const HKDF_VECTORS: &[Hkdf] = &[
    Hkdf {
        name: "RFC 5869 A.1 (basic)",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "000102030405060708090a0b0c",
        info: "f0f1f2f3f4f5f6f7f8f9",
        okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
              34007208d5b887185865",
    },
    Hkdf {
        name: "RFC 5869 A.2 (long inputs and output)",
        ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              404142434445464748494a4b4c4d4e4f",
        salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
               808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
               a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
               d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
               f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
              59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
              cc30c58179ec3e87c14c01d5c1f3434f1d87",
    },
    Hkdf {
        name: "RFC 5869 A.3 (no salt, no info)",
        ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        salt: "",
        info: "",
        okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
              9d201395faa4b61a96c8",
    },
];

#[test]
fn hkdf_sha256_gives_the_published_output_keying_material() {
    for v in HKDF_VECTORS {
        let want = hex(v.okm);
        let mut got = vec![0u8; want.len()];
        hkdf_sha256(&hex(v.ikm), &hex(v.salt), &hex(v.info), &mut got).expect("expand");
        assert_eq!(got, want, "{}", v.name);
    }
    // an output longer than 255 blocks of SHA-256 is refused, not truncated
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert!(hkdf_sha256(b"ikm", b"salt", b"info", &mut too_long).is_none());
}
