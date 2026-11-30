//! VEZHA-36 O1b QA, plain tier: the two copies of `strip_userinfo` over the same 45 shapes, the subject builders against hostile
//! pieces, and the six-token rule of the tunnel subject.

use uuid::Uuid;
use vezha_application::{Seal, Subject, Subjects};

/// (input, expected). The user info of each ends at the LAST `@`; the shapes are the adapter's own table
/// (`vezha-adapter-nats/tests/qa_o1b_strip_userinfo.rs`), the secrets are the pieces left of the last `@`.
const VECTORS: &[(&str, &str)] = &[
    ("nats://h:4222", "nats://h:4222"),
    ("nats://u-S:p-S@h:4222", "nats://h:4222"),
    ("tls://u-S:p-S@h:4222", "tls://h:4222"),
    ("nats://u-S@h:4222", "nats://h:4222"),
    ("nats://:p-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S@w-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S:q-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S%40w-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S/w-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S?w-S@h:4222", "nats://h:4222"),
    ("nats://u-S:p-S#w-S@h:4222", "nats://h:4222"),
    ("u-S:p-S@h:4222", "h:4222"),
    ("u-S@h", "h"),
    ("nats://u-S:p-S@[::1]:4222", "nats://[::1]:4222"),
    (
        "nats://u-S:p-S@[2001:db8::1]:4222",
        "nats://[2001:db8::1]:4222",
    ),
    ("nats://[::1]:4222", "nats://[::1]:4222"),
    ("  nats://u-S:p-S@h:4222  ", "nats://h:4222"),
    (
        "nats://u-S:p-S@h1:4222,nats://u2-S:p2-S@h2:4222",
        "nats://h1:4222,nats://h2:4222",
    ),
    (
        "nats://h1:4222, tls://u-S:p-S@h2",
        "nats://h1:4222,tls://h2",
    ),
    ("nats://u-S:p-S@h:4222,", "nats://h:4222,"),
    ("", ""),
    ("nats://", "nats://"),
    ("nats://@h", "nats://h"),
    ("nats://u-S:p-S@", "nats://"),
    ("ws://u-S:p-S@h:8080/nats", "ws://h:8080/nats"),
    ("wss://u-S:p-S@h/path", "wss://h/path"),
    ("nats://h:4222/path@x", "nats://x"),
    ("NATS://U-S:P-S@H", "NATS://H"),
    ("nats://üser-S:pässwörd-S@h", "nats://h"),
    ("nats://u-S:p-S@h:4222 nats://u2-S:p2-S@h2", "nats://h2"),
    ("nats://u-S:p-S@h\n:4222", "nats://h\n:4222"),
    ("nats://u-S:p-S@@h", "nats://h"),
    ("nats://@@@h", "nats://h"),
    ("nats://u-S:p-S@h:4222?x=1", "nats://h:4222?x=1"),
    ("nats://u-S:p-S@h:4222#f", "nats://h:4222#f"),
    ("nats:/u-S:p-S@h", "h"),
    ("nats://u-S:p-S@h,u2-S:p2-S@h2", "nats://h,h2"),
    ("nats://u-S:p-S@h:4222,,nats://x", "nats://h:4222,,nats://x"),
    ("://u-S:p-S@h", "://h"),
    ("nats://u-S:p-S@h:4222\r\n", "nats://h:4222"),
    ("nats://user-S%3Apass-S@h", "nats://h"),
    ("nats://[u-S:p-S]@h", "nats://h"),
    ("nats://u-S:p-S@h:4222/%2F", "nats://h:4222/%2F"),
    ("nats://a-S@b-S@c-S@d", "nats://d"),
];

#[test]
fn the_backends_strip_userinfo_is_the_adapters_on_45_shapes() {
    assert_eq!(
        VECTORS.len(),
        44,
        "the adapter's table has one more row: the 10 000 character user info"
    );
    for (input, expected) in VECTORS {
        assert_eq!(
            crate::nats_auth::strip_userinfo(input),
            *expected,
            "backend copy, {input:?}"
        );
        assert_eq!(
            vezha_adapter_nats::strip_userinfo(input),
            *expected,
            "adapter copy, {input:?}"
        );
    }
    let long = format!("nats://{}:{}@h", "x".repeat(5000), "x".repeat(5000));
    assert_eq!(crate::nats_auth::strip_userinfo(&long), "nats://h");
    assert_eq!(vezha_adapter_nats::strip_userinfo(&long), "nats://h");
}

/// The pieces a session id or a frame kind could be made of by a hostile peer (an agent names its sessions in the frames it sends to
/// the ingress node): the builders refuse every one that is not ONE plain token, and what they accept is exactly one more token.
#[test]
fn the_subject_builders_refuse_hostile_pieces() {
    let server = Uuid::from_u128(7);
    let refused: Vec<String> = vec![
        String::new(),
        ".".into(),
        "a.b".into(),
        ".a".into(),
        "a.".into(),
        "a b".into(),
        " ".into(),
        "a\tb".into(),
        "a\nb".into(),
        "a\r\nPUB x 1".into(),
        "a\0b".into(),
        "\u{0}".into(),
        "*".into(),
        ">".into(),
        "a*".into(),
        "*a".into(),
        "a>b".into(),
        "a.>".into(),
        "a.*".into(),
        "\u{a0}".into(),      // no-break space
        "\u{2028}".into(),    // line separator
        "a\u{85}b".into(),    // next line (a control character)
        "a\u{1b}[31m".into(), // an escape
    ];
    for piece in &refused {
        assert!(
            Subjects::tunnel_to_agent(server, piece, "k").is_err(),
            "session {piece:?}"
        );
        assert!(
            Subjects::tunnel_to_agent(server, "s", piece).is_err(),
            "kind {piece:?}"
        );
        assert!(
            Subjects::tunnel_out(piece, "k", server).is_err(),
            "out session {piece:?}"
        );
        assert!(
            Subjects::tunnel_out("s", piece, server).is_err(),
            "out kind {piece:?}"
        );
        assert!(
            Subjects::tunnel_mode(piece, server).is_err(),
            "mode {piece:?}"
        );
        assert!(
            Subjects::tunnel_out_session(piece).is_err(),
            "pattern {piece:?}"
        );
        assert!(
            Subjects::tunnel_mode_session(piece).is_err(),
            "pattern {piece:?}"
        );
    }
    // what is accepted is one token and stays in its family (so it is sealed, whatever it holds)
    for piece in [
        "сессия",
        "a-b_c",
        "A",
        "0",
        "a\u{200b}b",
        "😀",
        "a:b",
        "a%2eb",
        "a/b",
        "a\\b",
        "'a'",
        "\"a\"",
    ] {
        let subject = Subjects::tunnel_to_agent(server, piece, "k").expect(piece);
        assert_eq!(
            subject.as_str().split('.').count(),
            6,
            "{piece:?}: {subject}"
        );
        assert_eq!(Subjects::seal_of(&subject), Seal::Sealed);
        assert!(Subject::new(subject.as_str()).is_ok());
    }
}

/// F4 of the O1b QA, FIXED in the O1b integration: a subject with no length limit was a registry gap (the builders accepted a token of
/// any length, and a NATS server closes a connection whose control line passes 4096 bytes, `-ERR 'Maximum Control Line Exceeded'`).
/// This was `qa_pin_a_very_long_session_id_is_accepted_by_the_builder_today` (it pinned that a 10 000 character session id was
/// accepted, "so that a fix has to move it"); now a piece of one token is at most 128 characters, the builders refuse a longer one, and
/// through the call sites' facades (`nats_calls`) the refusal is the failed publish / subscribe that every refused subject already is,
/// and NOTHING reaches the server (the in-process stub records every publish and every subscription).
#[tokio::test]
async fn qa_a_very_long_session_id_is_refused_by_the_builders_and_never_reaches_the_server() {
    let long = "s".repeat(10_000);
    assert_eq!(
        Subjects::tunnel_out(&long, "terminal-data", Uuid::from_u128(1)),
        Err(vezha_application::SubjectError::TokenTooLong)
    );
    let stub = crate::nats_stub::NatsStub::start().await;
    let bus = crate::nats_stub::connect_bus(&stub.url()).await;
    let server = Uuid::from_u128(1);
    for (name, outcome) in [
        (
            "publish_to_agent",
            crate::nats_calls::publish_to_agent(&*bus, server, &long, "k", Vec::new()).await,
        ),
        (
            "publish_to_agent (kind)",
            crate::nats_calls::publish_to_agent(&*bus, server, "s", &long, Vec::new()).await,
        ),
        (
            "publish_tunnel_out",
            crate::nats_calls::publish_tunnel_out(&*bus, &long, "k", server, Vec::new()).await,
        ),
        (
            "publish_tunnel_mode",
            crate::nats_calls::publish_tunnel_mode(&*bus, &long, server, Vec::new()).await,
        ),
    ] {
        assert!(
            matches!(&outcome, Err(vezha_application::BusError::PublishFailed(text)) if text.contains("the subject is refused")),
            "{name}: {outcome:?}"
        );
    }
    for (name, outcome) in [
        (
            "subscribe_tunnel_out",
            crate::nats_calls::subscribe_tunnel_out(&*bus, &long)
                .await
                .map(|_| ()),
        ),
        (
            "subscribe_tunnel_mode",
            crate::nats_calls::subscribe_tunnel_mode(&*bus, &long)
                .await
                .map(|_| ()),
        ),
    ] {
        assert!(
            matches!(&outcome, Err(vezha_application::BusError::SubscribeFailed(text)) if text.contains("the subject is refused")),
            "{name}: {outcome:?}"
        );
    }
    // a marker published after them has reached the stub: everything earlier on this connection has (a refused one never left)
    crate::nats_stub::sync(&bus, &stub).await;
    assert!(
        stub.published()
            .iter()
            .all(|p| p.subject.starts_with("vezha.marker.")),
        "a 10 000 character subject reached the server: {:?}",
        stub.published()
            .iter()
            .map(|p| p.subject.len())
            .collect::<Vec<_>>()
    );
    assert!(
        stub.subscriptions().iter().all(|s| s.len() < 200),
        "a long subscription reached the server"
    );
    // the boundary: 128 characters are fine and do reach it
    let ok = "s".repeat(128);
    crate::nats_calls::publish_tunnel_mode(&*bus, &ok, server, Vec::new())
        .await
        .expect("128 characters are a token");
    crate::nats_stub::sync(&bus, &stub).await;
    assert!(
        stub.published()
            .iter()
            .any(|p| p.subject.starts_with("vezha.tunnel-mode.sss")),
        "{:?}",
        stub.published()
            .iter()
            .map(|p| p.subject.len())
            .collect::<Vec<_>>()
    );
}

/// The six-token rule: the registry's parse takes `vezha.tunnel.<server>.to-agent.<session>.<kind>` and nothing longer or shorter;
/// the old handler took six or MORE and ignored the rest. What the seventh token could have been used for: nothing, the handler read
/// the kind from the sixth, and the MAC (keyed deployments) binds the whole subject.
#[test]
fn the_tunnel_parse_is_exactly_six_tokens() {
    let id = Uuid::from_u128(0xabcdef_u128 << 64 | 9);
    for (tail, ok) in [
        ("s.k", true),
        ("s.k.extra", false),
        ("s.k.extra.more", false),
        ("s", false),
        ("", false),
    ] {
        let text = format!("vezha.tunnel.{id}.to-agent.{tail}");
        let Ok(subject) = Subject::new(text.clone()) else {
            assert!(!ok, "{text}");
            continue;
        };
        assert_eq!(
            Subjects::parse_tunnel_to_agent(&subject).is_some(),
            ok,
            "{text}"
        );
    }
    // a server id that is not the canonical spelling (upper case, simple form) is refused too
    for server in [
        id.simple().to_string(),
        id.to_string().to_uppercase(),
        id.braced().to_string(),
    ] {
        if let Ok(subject) = Subject::new(format!("vezha.tunnel.{server}.to-agent.s.k")) {
            assert!(
                Subjects::parse_tunnel_to_agent(&subject).is_none(),
                "{server}"
            );
        }
    }
}
