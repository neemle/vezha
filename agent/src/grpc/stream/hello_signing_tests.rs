use super::sign_hello_with_secret;
use hmac::{Hmac, Mac};

const SECRET: [u8; 32] = [7; 32];

/// VEZHA-159: the backend refuses a hello whose nonce it has seen, so a reconnecting agent
/// must draw a new nonce for EVERY hello, also within the same second and for the same
/// session id: two calls with identical inputs differ, and each proof still verifies.
#[test]
fn two_signings_of_the_same_inputs_have_different_nonces_and_proofs() {
    let (hmac_a, nonce_a, ts_a) = sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000);
    let (hmac_b, nonce_b, ts_b) = sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000);
    assert_eq!(ts_a, ts_b);
    assert_ne!(
        nonce_a, nonce_b,
        "the same nonce twice: a reconnect would be refused"
    );
    assert_ne!(hmac_a, hmac_b);
    for (hmac_hex, nonce) in [(hmac_a, nonce_a), (hmac_b, nonce_b)] {
        assert_eq!(nonce.len(), 32);
        assert!(nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&SECRET).unwrap();
        mac.update(format!("identity_v1|srv|sess|{nonce}|1800000000").as_bytes());
        let expected: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hmac_hex, expected);
    }
}

#[test]
fn a_thousand_signings_never_repeat_a_nonce() {
    let nonces: std::collections::HashSet<String> = (0..1_000)
        .map(|_| sign_hello_with_secret(&SECRET, "srv", "sess", 1_800_000_000).1)
        .collect();
    assert_eq!(nonces.len(), 1_000);
}
