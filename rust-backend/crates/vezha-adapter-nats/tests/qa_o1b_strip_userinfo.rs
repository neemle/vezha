//! VEZHA-36 O1b QA, plain tier: `strip_userinfo` against 45 URL shapes. Since the O1b QA fix the function is not only for logs: the
//! address handed to the client is `strip_userinfo(url)`, so it must (a) never leave a piece of the user info behind and (b) never
//! change what the address says (scheme, host, port, path) when there is no user info. The backend's `nats_auth.rs` keeps its own
//! copy for the settings' `Debug`; `qa_o1b_strip_userinfo_tests` in the backend runs the same vectors through it.
//!
//! Each row: (input, expected, the secrets that must not be in the output). The one KNOWN limit is documented in its row: the user
//! info ends at the LAST `@` of an address (a password may hold `/`, `?`, `#` and `@`: a base64 password does), so an `@` in the PATH
//! or query of an address ends the user info there and eats the host. A NATS address has no path or query; a `ws://` one has a path
//! that no deployment writes with an `@` in it.

use vezha_adapter_nats::strip_userinfo;

const VECTORS: &[(&str, &str, &[&str])] = &[
    ("nats://h:4222", "nats://h:4222", &[]),
    ("nats://u-S:p-S@h:4222", "nats://h:4222", &["u-S", "p-S"]),
    ("tls://u-S:p-S@h:4222", "tls://h:4222", &["u-S", "p-S"]),
    ("nats://u-S@h:4222", "nats://h:4222", &["u-S"]),
    ("nats://:p-S@h:4222", "nats://h:4222", &["p-S"]),
    (
        "nats://u-S:p-S@w-S@h:4222",
        "nats://h:4222",
        &["u-S", "p-S", "w-S"],
    ),
    (
        "nats://u-S:p-S:q-S@h:4222",
        "nats://h:4222",
        &["u-S", "p-S", "q-S"],
    ),
    (
        "nats://u-S:p-S%40w-S@h:4222",
        "nats://h:4222",
        &["p-S", "w-S"],
    ),
    (
        "nats://u-S:p-S/w-S@h:4222",
        "nats://h:4222",
        &["p-S", "w-S"],
    ),
    (
        "nats://u-S:p-S?w-S@h:4222",
        "nats://h:4222",
        &["p-S", "w-S"],
    ),
    (
        "nats://u-S:p-S#w-S@h:4222",
        "nats://h:4222",
        &["p-S", "w-S"],
    ),
    ("u-S:p-S@h:4222", "h:4222", &["u-S", "p-S"]),
    ("u-S@h", "h", &["u-S"]),
    (
        "nats://u-S:p-S@[::1]:4222",
        "nats://[::1]:4222",
        &["u-S", "p-S"],
    ),
    (
        "nats://u-S:p-S@[2001:db8::1]:4222",
        "nats://[2001:db8::1]:4222",
        &["u-S", "p-S"],
    ),
    ("nats://[::1]:4222", "nats://[::1]:4222", &[]),
    (
        "  nats://u-S:p-S@h:4222  ",
        "nats://h:4222",
        &["u-S", "p-S"],
    ),
    (
        "nats://u-S:p-S@h1:4222,nats://u2-S:p2-S@h2:4222",
        "nats://h1:4222,nats://h2:4222",
        &["u-S", "p-S", "u2-S", "p2-S"],
    ),
    (
        "nats://h1:4222, tls://u-S:p-S@h2",
        "nats://h1:4222,tls://h2",
        &["u-S", "p-S"],
    ),
    ("nats://u-S:p-S@h:4222,", "nats://h:4222,", &["u-S", "p-S"]),
    ("", "", &[]),
    ("nats://", "nats://", &[]),
    ("nats://@h", "nats://h", &[]),
    ("nats://u-S:p-S@", "nats://", &["u-S", "p-S"]),
    (
        "ws://u-S:p-S@h:8080/nats",
        "ws://h:8080/nats",
        &["u-S", "p-S"],
    ),
    ("wss://u-S:p-S@h/path", "wss://h/path", &["u-S", "p-S"]),
    // KNOWN LIMIT: an `@` in the path ends the user info there (see the module doc)
    ("nats://h:4222/path@x", "nats://x", &[]),
    ("NATS://U-S:P-S@H", "NATS://H", &["U-S", "P-S"]),
    (
        "nats://üser-S:pässwörd-S@h",
        "nats://h",
        &["üser-S", "pässwörd-S"],
    ),
    (
        "nats://u-S:p-S@h:4222 nats://u2-S:p2-S@h2",
        "nats://h2",
        &["u-S", "p-S", "u2-S", "p2-S"],
    ),
    (
        "nats://u-S:p-S@h\n:4222",
        "nats://h\n:4222",
        &["u-S", "p-S"],
    ),
    ("nats://u-S:p-S@@h", "nats://h", &["u-S", "p-S"]),
    ("nats://@@@h", "nats://h", &[]),
    (
        "nats://u-S:p-S@h:4222?x=1",
        "nats://h:4222?x=1",
        &["u-S", "p-S"],
    ),
    (
        "nats://u-S:p-S@h:4222#f",
        "nats://h:4222#f",
        &["u-S", "p-S"],
    ),
    ("nats:/u-S:p-S@h", "h", &["u-S", "p-S"]),
    (
        "nats://u-S:p-S@h,u2-S:p2-S@h2",
        "nats://h,h2",
        &["u-S", "p-S", "u2-S", "p2-S"],
    ),
    (
        "nats://u-S:p-S@h:4222,,nats://x",
        "nats://h:4222,,nats://x",
        &["u-S", "p-S"],
    ),
    ("://u-S:p-S@h", "://h", &["u-S", "p-S"]),
    (
        "nats://u-S:p-S@h:4222\r\n",
        "nats://h:4222",
        &["u-S", "p-S"],
    ),
    (
        "nats://user-S%3Apass-S@h",
        "nats://h",
        &["user-S", "pass-S"],
    ),
    ("nats://[u-S:p-S]@h", "nats://h", &["u-S", "p-S"]),
    (
        "nats://u-S:p-S@h:4222/%2F",
        "nats://h:4222/%2F",
        &["u-S", "p-S"],
    ),
    ("nats://a-S@b-S@c-S@d", "nats://d", &["a-S", "b-S", "c-S"]),
    // a 10 000 character user info
    ("LONG", "nats://h", &["xxxxxxxxxx"]),
];

#[test]
fn the_adapters_strip_userinfo_against_45_shapes() {
    assert_eq!(VECTORS.len(), 45);
    for (input, expected, secrets) in VECTORS {
        let input_owned;
        let input = if *input == "LONG" {
            input_owned = format!("nats://{}:{}@h", "x".repeat(5000), "x".repeat(5000));
            input_owned.as_str()
        } else {
            *input
        };
        let out = strip_userinfo(input);
        assert_eq!(&out, expected, "input {input:?}");
        for secret in *secrets {
            assert!(!out.contains(secret), "{secret:?} left in {out:?}");
        }
        // idempotent: stripping what is stripped changes nothing
        assert_eq!(strip_userinfo(&out), out, "not idempotent for {input:?}");
    }
}

/// What the client is given is the stripped address: for every shape that is a valid server address WITHOUT user info the stripped
/// form is the very same string (the fix changes nothing for a deployment whose `NATS_URL` has no user info: the production
/// stack's is `nats://nats:4222`).
#[test]
fn an_address_without_user_info_is_returned_unchanged() {
    for url in [
        "nats://nats:4222",
        "nats://127.0.0.1:4222",
        "tls://nats.example.com:4222",
        "nats://[::1]:4222",
        "nats://a:4222,nats://b:4222,nats://c:4222",
        "nats://h",
        "h:4222",
        "ws://h:8080/path",
        "wss://h/path/with/segments",
    ] {
        assert_eq!(strip_userinfo(url), url);
    }
}
