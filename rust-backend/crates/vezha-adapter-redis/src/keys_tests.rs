//! The key families, pinned by values written out by hand (never derived with the code under test).

use uuid::Uuid;

use crate::keys::{
    HELLO_NONCE_PREFIX, TELEMETRY_PREFIX, hello_nonce_key, hex_lower, telemetry_key,
};

const SERVER: Uuid = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);

#[test]
fn the_prefixes_are_the_ones_the_backend_writes() {
    assert_eq!(TELEMETRY_PREFIX, "vezha:telemetry:");
    assert_eq!(HELLO_NONCE_PREFIX, "vezha:hello-nonce:");
}

#[test]
fn a_telemetry_key_is_the_prefix_and_the_hyphenated_lower_case_uuid() {
    assert_eq!(
        telemetry_key(SERVER),
        "vezha:telemetry:01234567-89ab-cdef-0123-456789abcdef"
    );
    assert_eq!(
        telemetry_key(Uuid::nil()),
        "vezha:telemetry:00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        telemetry_key(Uuid::from_u128(u128::MAX)),
        "vezha:telemetry:ffffffff-ffff-ffff-ffff-ffffffffffff",
        "lower case, not upper"
    );
}

#[test]
fn a_nonce_key_is_the_prefix_the_server_and_the_digest_in_lower_case_hex() {
    let digest: Vec<u8> = (0u8..16).collect();
    assert_eq!(
        hello_nonce_key(SERVER, &digest),
        "vezha:hello-nonce:01234567-89ab-cdef-0123-456789abcdef:000102030405060708090a0b0c0d0e0f"
    );
    assert_eq!(
        hello_nonce_key(SERVER, &[0xAB, 0xCD, 0xEF, 0x00, 0xFF]),
        "vezha:hello-nonce:01234567-89ab-cdef-0123-456789abcdef:abcdef00ff"
    );
}

#[test]
fn a_digest_of_any_length_is_spelled_two_digits_a_byte() {
    assert_eq!(
        hello_nonce_key(SERVER, &[]),
        "vezha:hello-nonce:01234567-89ab-cdef-0123-456789abcdef:"
    );
    assert_eq!(hex_lower(&[0x05]), "05", "a leading zero is kept");
    assert_eq!(hex_lower(&[0x00, 0x00]), "0000");
    assert_eq!(hex_lower(&[0u8; 32]).len(), 64);
    // every byte value, against the formatter of the standard library (not the table the code uses)
    let all: Vec<u8> = (0..=255u8).collect();
    let expected: String = all.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex_lower(&all), expected);
}

#[test]
fn two_servers_or_two_digests_never_share_a_key() {
    let other = Uuid::from_u128(1);
    assert_ne!(telemetry_key(SERVER), telemetry_key(other));
    assert_ne!(
        hello_nonce_key(SERVER, &[1]),
        hello_nonce_key(other, &[1]),
        "the server is part of the key"
    );
    assert_ne!(
        hello_nonce_key(SERVER, &[1]),
        hello_nonce_key(SERVER, &[2]),
        "the digest is part of the key"
    );
    assert_ne!(
        telemetry_key(SERVER),
        hello_nonce_key(SERVER, &[]),
        "the two families are disjoint"
    );
}
