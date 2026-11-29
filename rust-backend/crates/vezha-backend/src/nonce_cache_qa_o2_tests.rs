//! VEZHA-36 O2 QA: the Redis key of a hello nonce, as the backend's `ReplayGuard` writes it TODAY, against an independent derivation
//! (Python `hashlib`: `sha256(nonce)[:16]`, hex, `vezha:hello-nonce:{server}:{hex}`; 20 vectors: the empty nonce, unicode, an embedded
//! NUL, a 1000 and a 65 536 character nonce). The same 20 keys are pinned in `vezha-adapter-redis/tests/qa_o2.rs` for the adapter's
//! builder, so the call site and the registry that replaces it (O2b) are held to one derivation that neither of them wrote.

use std::sync::Arc;
use std::sync::atomic::AtomicI64;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::nonce_cache::{NonceCache, ReplayGuard};
use super::redis_stub::RedisStub;

/// `(server, nonce spec, digest hex, key)`: `<c*N>` is the character `c` repeated `N` times.
const VECTORS: &[(&str, &str, &str, &str)] = &[
    (
        "00000000-0000-0000-0000-000000000000",
        "",
        "e3b0c44298fc1c149afbf4c8996fb924",
        "vezha:hello-nonce:00000000-0000-0000-0000-000000000000:e3b0c44298fc1c149afbf4c8996fb924",
    ),
    (
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "a",
        "ca978112ca1bbdcafac231b39a23dc4d",
        "vezha:hello-nonce:ffffffff-ffff-ffff-ffff-ffffffffffff:ca978112ca1bbdcafac231b39a23dc4d",
    ),
    (
        "123e4567-e89b-12d3-a456-426614174000",
        "00000000000000000000000000000000",
        "84e0c0eafaa95a34c293f278ac52e45c",
        "vezha:hello-nonce:123e4567-e89b-12d3-a456-426614174000:84e0c0eafaa95a34c293f278ac52e45c",
    ),
    (
        "0192f1a0-7b3c-7cde-9a11-0242ac120002",
        "ffffffffffffffffffffffffffffffff",
        "352302489bc2fcf025cf00cda8308033",
        "vezha:hello-nonce:0192f1a0-7b3c-7cde-9a11-0242ac120002:352302489bc2fcf025cf00cda8308033",
    ),
    (
        "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
        "Aa\u{e9}\u{fc}",
        "409f4e3eb8ff4716f2b359a37ee0acf7",
        "vezha:hello-nonce:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d:409f4e3eb8ff4716f2b359a37ee0acf7",
    ),
    (
        "00000000-0000-0000-0000-000000000000",
        "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30ce}\u{30f3}\u{30b9}",
        "bee426a7d248f7ef7b95435cf4a9b5a7",
        "vezha:hello-nonce:00000000-0000-0000-0000-000000000000:bee426a7d248f7ef7b95435cf4a9b5a7",
    ),
    (
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "emoji-\u{1f680}-\u{1f4a5}",
        "9032730a4e603b791a5b819307fdc9d6",
        "vezha:hello-nonce:ffffffff-ffff-ffff-ffff-ffffffffffff:9032730a4e603b791a5b819307fdc9d6",
    ),
    (
        "123e4567-e89b-12d3-a456-426614174000",
        "line\u{a}break",
        "697affca60d5d0dc96f00aac4b2d833e",
        "vezha:hello-nonce:123e4567-e89b-12d3-a456-426614174000:697affca60d5d0dc96f00aac4b2d833e",
    ),
    (
        "0192f1a0-7b3c-7cde-9a11-0242ac120002",
        "with space and :colon:",
        "9ad5bafc7a94f09390e7c8cef06b842b",
        "vezha:hello-nonce:0192f1a0-7b3c-7cde-9a11-0242ac120002:9ad5bafc7a94f09390e7c8cef06b842b",
    ),
    (
        "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
        "tab\u{9}here",
        "5b8765931ded06ac39c11c47f83f7457",
        "vezha:hello-nonce:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d:5b8765931ded06ac39c11c47f83f7457",
    ),
    (
        "00000000-0000-0000-0000-000000000000",
        "nul\u{0}byte",
        "a9512ba6902d2e41f0ff8e055f2c8ee7",
        "vezha:hello-nonce:00000000-0000-0000-0000-000000000000:a9512ba6902d2e41f0ff8e055f2c8ee7",
    ),
    (
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "<x*1000>",
        "44f8354494a5ba03ba1792a8d3e9c534",
        "vezha:hello-nonce:ffffffff-ffff-ffff-ffff-ffffffffffff:44f8354494a5ba03ba1792a8d3e9c534",
    ),
    (
        "123e4567-e89b-12d3-a456-426614174000",
        "<y*65536>",
        "0cf123b0126165f0de1c42fa66f11e82",
        "vezha:hello-nonce:123e4567-e89b-12d3-a456-426614174000:0cf123b0126165f0de1c42fa66f11e82",
    ),
    (
        "0192f1a0-7b3c-7cde-9a11-0242ac120002",
        "7d1f3a9c5b2e4d6f8a0c1e3b5d7f9a2c",
        "c4d874f79fcd01b40b6a916bf4f9f928",
        "vezha:hello-nonce:0192f1a0-7b3c-7cde-9a11-0242ac120002:c4d874f79fcd01b40b6a916bf4f9f928",
    ),
    (
        "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
        "ABCDEF0123456789abcdef0123456789",
        "426152863289e3031544547bc1176dc4",
        "vezha:hello-nonce:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d:426152863289e3031544547bc1176dc4",
    ),
    (
        "00000000-0000-0000-0000-000000000000",
        "../../etc/passwd",
        "3754d6cb3a38e1185e5b382d5f3ef3f1",
        "vezha:hello-nonce:00000000-0000-0000-0000-000000000000:3754d6cb3a38e1185e5b382d5f3ef3f1",
    ),
    (
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "vezha:hello-nonce:x:y",
        "a4bbca6b44c5e04b18aa0946c0eb1447",
        "vezha:hello-nonce:ffffffff-ffff-ffff-ffff-ffffffffffff:a4bbca6b44c5e04b18aa0946c0eb1447",
    ),
    (
        "123e4567-e89b-12d3-a456-426614174000",
        "\u{0}\u{1}\u{1f}",
        "a0aaf4465f4c921a200c54eec4b487a4",
        "vezha:hello-nonce:123e4567-e89b-12d3-a456-426614174000:a0aaf4465f4c921a200c54eec4b487a4",
    ),
    (
        "0192f1a0-7b3c-7cde-9a11-0242ac120002",
        "\u{10ffff}",
        "708b8add9f6b5b556a07b72973b10ff9",
        "vezha:hello-nonce:0192f1a0-7b3c-7cde-9a11-0242ac120002:708b8add9f6b5b556a07b72973b10ff9",
    ),
    (
        "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
        "cafe\u{301}",
        "81ef060bcd98adc7824eb5c1ada83c32",
        "vezha:hello-nonce:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d:81ef060bcd98adc7824eb5c1ada83c32",
    ),
];

const T0: i64 = 1_800_000_000;

fn expand(spec: &str) -> String {
    match spec.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        Some(inner) => {
            let (c, n) = inner.split_once('*').expect("c*N");
            c.repeat(n.parse().expect("N"))
        }
        None => spec.to_string(),
    }
}

#[tokio::test]
async fn qa_o2_the_key_the_guard_writes_is_the_independent_python_derivation_on_twenty_vectors() {
    assert_eq!(VECTORS.len(), 20);
    let stub = RedisStub::start().await;
    let now = Arc::new(AtomicI64::new(T0));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
    };
    let cache = NonceCache::with_clock(
        super::nonce_cache::MAX_ENTRIES,
        super::nonce_cache::MAX_PER_SERVER,
        clock,
    );
    let redis = super::connect_redis_at(stub.url())
        .await
        .expect("a Redis connection to the stub");
    let guard = ReplayGuard::with_cache(cache, Some(redis));
    for (server, spec, digest, key) in VECTORS {
        let nonce = expand(spec);
        let server: Uuid = server.parse().expect("a uuid");
        // the in-process digest agrees with Python's, byte for byte, before the guard is involved
        let ours = Sha256::digest(nonce.as_bytes());
        let hex: String = ours[..16].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(&hex, digest, "sha256 prefix of {spec:.20}");
        assert_eq!(guard.admit(server, &nonce, T0).await, Ok(()), "{spec:.20}");
        let written = stub.nx_keys();
        assert!(
            written.iter().any(|(k, ttl)| k == key && *ttl == Some(150)),
            "{key} (ttl 150) is not among the keys the guard wrote: {written:?}"
        );
    }
    assert_eq!(
        stub.nx_keys().len(),
        20,
        "one key per vector and no other write"
    );
}
