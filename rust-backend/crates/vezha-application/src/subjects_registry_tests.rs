//! VEZHA-36 O1a: the subject registry against the literal formats the backend spells TODAY (golden strings, written down from
//! the production source at the time of the slice: `format!("vezha.cmd.{server_id}")` in `grpc_modes.rs` / `http/server_ops.rs`,
//! the `to-agent` formats of `http/ws.rs` / `http/ws_terminal.rs`, `terminal_audit_mode::mode_subject`, the constants of the
//! evaluator, the notification worker and the presence beat). A builder that drifts from its string is a red test here, and
//! the backend's own `nats_wire_golden_tests` pins the other side (the literals of the source).

use uuid::Uuid;

use crate::subjects::{Seal, Subject, SubjectError, SubjectKind, SubjectPattern, Subjects};

const SERVER: &str = "11111111-2222-3333-4444-555555555555";
const SESSION: &str = "5e5510a0-0000-4000-8000-00000000abcd";

fn server() -> Uuid {
    Uuid::parse_str(SERVER).unwrap()
}

fn s(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

#[test]
fn every_builder_spells_the_string_the_backend_spells_today() {
    let ok = |r: Result<Subject, SubjectError>| r.unwrap().as_str().to_string();
    assert_eq!(
        Subjects::cmd(server()).as_str(),
        format!("vezha.cmd.{SERVER}")
    );
    assert_eq!(
        Subjects::config(server()).as_str(),
        format!("vezha.config.{SERVER}")
    );
    assert_eq!(
        ok(Subjects::tunnel_to_agent(
            server(),
            SESSION,
            "start-terminal"
        )),
        format!("vezha.tunnel.{SERVER}.to-agent.{SESSION}.start-terminal")
    );
    assert_eq!(
        ok(Subjects::tunnel_to_agent(
            server(),
            SESSION,
            "terminal-resize"
        )),
        format!("vezha.tunnel.{SERVER}.to-agent.{SESSION}.terminal-resize")
    );
    assert_eq!(
        ok(Subjects::tunnel_out(SESSION, "terminal-data", server())),
        format!("vezha.tunnel-out.{SESSION}.terminal-data.{SERVER}")
    );
    assert_eq!(
        ok(Subjects::tunnel_mode(SESSION, server())),
        format!("vezha.tunnel-mode.{SESSION}.{SERVER}")
    );
    assert_eq!(
        Subjects::telemetry_accepted().as_str(),
        "vezha.telemetry.accepted"
    );
    assert_eq!(
        Subjects::alert_rules_changed().as_str(),
        "vezha.alert_rules.changed"
    );
    assert_eq!(
        Subjects::presence().as_str(),
        "vezha.alert-evaluator.presence"
    );
    assert_eq!(
        Subjects::incident_started().as_str(),
        "vezha.incident.started"
    );
    assert_eq!(
        Subjects::incident_resolved().as_str(),
        "vezha.incident.resolved"
    );
    assert_eq!(
        Subjects::notification_request().as_str(),
        "vezha.notification.request"
    );
}

#[test]
fn every_pattern_builder_spells_the_string_the_backend_subscribes_to_today() {
    assert_eq!(
        Subjects::tunnel_to_agent_all(server()).as_str(),
        format!("vezha.tunnel.{SERVER}.>")
    );
    assert_eq!(
        Subjects::tunnel_out_session(SESSION).unwrap().as_str(),
        format!("vezha.tunnel-out.{SESSION}.>")
    );
    assert_eq!(
        Subjects::tunnel_mode_session(SESSION).unwrap().as_str(),
        format!("vezha.tunnel-mode.{SESSION}.>")
    );
}

#[test]
fn a_pattern_matches_the_subjects_it_is_for_and_no_other_agents() {
    let all = Subjects::tunnel_to_agent_all(server());
    assert!(all.matches(&Subjects::tunnel_to_agent(server(), SESSION, "vnc").unwrap()));
    let other = Uuid::from_u128(7);
    assert!(!all.matches(&Subjects::tunnel_to_agent(other, SESSION, "vnc").unwrap()));
    let out = Subjects::tunnel_out_session(SESSION).unwrap();
    assert!(out.matches(&Subjects::tunnel_out(SESSION, "terminal-data", server()).unwrap()));
    // the older `<session>.<kind>` subject, without an owner, is matched as well (rolling upgrade)
    assert!(out.matches(&s(&format!("vezha.tunnel-out.{SESSION}.terminal-data"))));
    assert!(!out.matches(&Subjects::tunnel_out("another", "terminal-data", server()).unwrap()));
    let mode = Subjects::tunnel_mode_session(SESSION).unwrap();
    assert!(mode.matches(&Subjects::tunnel_mode(SESSION, server()).unwrap()));
}

#[test]
fn the_pieces_of_one_token_are_one_token() {
    let bad: [(&str, SubjectError); 8] = [
        ("", SubjectError::Empty),
        ("a.b", SubjectError::NotOneToken),
        ("a b", SubjectError::Whitespace),
        ("a\nb", SubjectError::Whitespace),
        ("*", SubjectError::WildcardInSubject),
        (">", SubjectError::WildcardInSubject),
        ("a*", SubjectError::WildcardInSubject),
        ("a>b", SubjectError::WildcardInSubject),
    ];
    for (piece, expected) in bad {
        assert_eq!(
            Subjects::tunnel_to_agent(server(), piece, "k"),
            Err(expected),
            "session {piece:?}"
        );
        assert_eq!(
            Subjects::tunnel_to_agent(server(), "s", piece),
            Err(expected),
            "kind {piece:?}"
        );
        assert_eq!(
            Subjects::tunnel_out(piece, "k", server()),
            Err(expected),
            "session {piece:?}"
        );
        assert_eq!(
            Subjects::tunnel_out("s", piece, server()),
            Err(expected),
            "kind {piece:?}"
        );
        assert_eq!(
            Subjects::tunnel_mode(piece, server()),
            Err(expected),
            "session {piece:?}"
        );
        assert_eq!(
            Subjects::tunnel_out_session(piece).map(|p| p.to_string()),
            Err(expected)
        );
        assert_eq!(
            Subjects::tunnel_mode_session(piece).map(|p| p.to_string()),
            Err(expected)
        );
    }
    // what the builders accept is a valid subject and pattern (the type is the proof)
    let _ = SubjectPattern::new(Subjects::tunnel_to_agent_all(server()).as_str()).unwrap();
}

/// F4 of the O1b QA (VEZHA-36 O1b integration): a piece that goes into one token is at most 128 CHARACTERS (not bytes: 128 two-byte
/// letters are fine, they are still far below the server's 4096-byte control line). The 128th passes, the 129th is refused by EVERY
/// builder that takes a piece (the five of them, the two patterns), and the refusal is the one the builders already have: an
/// `Err(SubjectError)`, nothing built.
#[test]
fn a_piece_longer_than_128_characters_is_refused_by_every_builder_and_128_is_fine() {
    use crate::subjects::registry::ONE_TOKEN_MAX_CHARS;
    assert_eq!(ONE_TOKEN_MAX_CHARS, 128);
    let longest = "s".repeat(128);
    let wide = "ж".repeat(128);
    let too_long = "s".repeat(129);
    let way_too_long = "s".repeat(5000);
    for piece in [&longest, &wide] {
        Subjects::tunnel_to_agent(server(), piece, "k").unwrap();
        Subjects::tunnel_to_agent(server(), "s", piece).unwrap();
        Subjects::tunnel_out(piece, "k", server()).unwrap();
        Subjects::tunnel_out("s", piece, server()).unwrap();
        Subjects::tunnel_mode(piece, server()).unwrap();
        Subjects::tunnel_out_session(piece).unwrap();
        Subjects::tunnel_mode_session(piece).unwrap();
    }
    for piece in [&too_long, &way_too_long] {
        let refused = SubjectError::TokenTooLong;
        assert_eq!(
            Subjects::tunnel_to_agent(server(), piece, "k"),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_to_agent(server(), "s", piece),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_out(piece, "k", server()),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_out("s", piece, server()),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_mode(piece, server()),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_out_session(piece).map(|p| p.to_string()),
            Err(refused)
        );
        assert_eq!(
            Subjects::tunnel_mode_session(piece).map(|p| p.to_string()),
            Err(refused)
        );
    }
    assert_eq!(
        SubjectError::TokenTooLong.to_string(),
        "a piece of a subject is longer than 128 characters"
    );
}

/// One sample subject per kind.
fn sample(kind: SubjectKind) -> Subject {
    match kind {
        SubjectKind::Cmd => Subjects::cmd(server()),
        SubjectKind::TunnelToAgent => {
            Subjects::tunnel_to_agent(server(), SESSION, "start-terminal").unwrap()
        }
        SubjectKind::TunnelOut => Subjects::tunnel_out(SESSION, "terminal-data", server()).unwrap(),
        SubjectKind::TunnelMode => Subjects::tunnel_mode(SESSION, server()).unwrap(),
        SubjectKind::Config => Subjects::config(server()),
        SubjectKind::TelemetryAccepted => Subjects::telemetry_accepted(),
        SubjectKind::AlertRulesChanged => Subjects::alert_rules_changed(),
        SubjectKind::Presence => Subjects::presence(),
        SubjectKind::IncidentStarted => Subjects::incident_started(),
        SubjectKind::IncidentResolved => Subjects::incident_resolved(),
        SubjectKind::NotificationRequest => Subjects::notification_request(),
    }
}

#[test]
fn every_kind_is_recognised_from_its_own_builder_and_no_other() {
    assert_eq!(SubjectKind::ALL.len(), 11);
    for kind in SubjectKind::ALL {
        assert_eq!(
            Subjects::kind_of(&sample(kind)),
            Some(kind),
            "{}",
            kind.name()
        );
    }
    // names are distinct and stable
    let mut names: Vec<_> = SubjectKind::ALL.iter().map(|k| k.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 11);
}

#[test]
fn the_five_sealed_kinds_and_the_six_plain_ones_are_exactly_the_lists_of_the_o0_audit() {
    // QA F1 of VEZHA-36 O0: sealed = cmd, tunnel (to the agent), tunnel-out, tunnel-mode, config;
    // plain = telemetry.accepted, alert_rules.changed, presence, incident.started / .resolved, notification.request
    let sealed: Vec<_> = SubjectKind::ALL
        .into_iter()
        .filter(|k| k.seal() == Seal::Sealed)
        .collect();
    assert_eq!(
        sealed,
        [
            SubjectKind::Cmd,
            SubjectKind::TunnelToAgent,
            SubjectKind::TunnelOut,
            SubjectKind::TunnelMode,
            SubjectKind::Config
        ]
    );
    let plain: Vec<_> = SubjectKind::ALL
        .into_iter()
        .filter(|k| k.seal() == Seal::Plain)
        .collect();
    assert_eq!(
        plain,
        [
            SubjectKind::TelemetryAccepted,
            SubjectKind::AlertRulesChanged,
            SubjectKind::Presence,
            SubjectKind::IncidentStarted,
            SubjectKind::IncidentResolved,
            SubjectKind::NotificationRequest
        ]
    );
    // and the policy of a concrete subject says the same as the policy of its kind
    for kind in SubjectKind::ALL {
        assert_eq!(
            Subjects::seal_of(&sample(kind)),
            kind.seal(),
            "{}",
            kind.name()
        );
    }
}

#[test]
fn a_subject_in_a_sealed_family_is_sealed_whatever_its_shape_and_a_reply_inbox_is_sealed() {
    for odd in [
        "vezha.cmd",
        "vezha.cmd.not-a-uuid",
        "vezha.cmd.11111111-2222-3333-4444-555555555555.extra",
        "vezha.tunnel.x.y",
        "vezha.tunnel.11111111-2222-3333-4444-555555555555.something-else",
        "vezha.tunnel-out.only-a-session",
        "vezha.tunnel-mode.s",
        "vezha.config.x.y.z",
    ] {
        assert_eq!(Subjects::seal_of(&s(odd)), Seal::Sealed, "{odd}");
    }
    for inbox in ["_INBOX.abc", "_INBOX.abc.def"] {
        assert_eq!(Subjects::seal_of(&s(inbox)), Seal::Sealed, "{inbox}");
    }
    for plain in [
        "contract.x.y",
        "vezha.other.thing",
        "vezha",
        "vezha.telemetry.accepted.more",
        "vezha.incident",
        "_INBOX",
        "x._INBOX.y",
        "VEZHA.cmd.x",
    ] {
        assert_eq!(Subjects::seal_of(&s(plain)), Seal::Plain, "{plain}");
    }
}

#[test]
fn a_malformed_subject_of_a_registry_family_has_no_kind() {
    for odd in [
        "vezha.cmd.not-a-uuid",
        "vezha.cmd.11111111222233334444555555555555",
        "vezha.cmd.11111111-2222-3333-4444-55555555555X",
        "vezha.cmd.11111111-2222-3333-4444-555555555555.x",
        "vezha.tunnel.11111111-2222-3333-4444-555555555555.from-agent.s.k",
        "vezha.tunnel.11111111-2222-3333-4444-555555555555.to-agent.s",
        "vezha.tunnel-out.s",
        "vezha.tunnel-out.a.b.c.d",
        "vezha.tunnel-mode.s.not-a-uuid",
        "vezha.telemetry.accepted.x",
        "contract.x",
    ] {
        assert_eq!(Subjects::kind_of(&s(odd)), None, "{odd}");
    }
}

#[test]
fn the_parse_functions_return_what_the_builders_were_given() {
    let id = server();
    assert_eq!(Subjects::parse_cmd(&Subjects::cmd(id)), Some(id));
    assert_eq!(Subjects::parse_config(&Subjects::config(id)), Some(id));
    assert_eq!(Subjects::parse_cmd(&Subjects::config(id)), None);
    let t = Subjects::tunnel_to_agent(id, SESSION, "terminal-data").unwrap();
    let parsed = Subjects::parse_tunnel_to_agent(&t).unwrap();
    assert_eq!(
        (parsed.server, parsed.session.as_str(), parsed.kind.as_str()),
        (id, SESSION, "terminal-data")
    );
    let out = Subjects::tunnel_out(SESSION, "terminal-data", id).unwrap();
    let parsed = Subjects::parse_tunnel_out(&out, SESSION).unwrap();
    assert_eq!(parsed.kind, "terminal-data");
    assert_eq!(parsed.owner.as_deref(), Some(SERVER));
    // another session is not this session's subject
    assert_eq!(Subjects::parse_tunnel_out(&out, "other"), None);
    // the older subject has no owner; a longer one keeps the rest (what `split_tunnel_out_subject` calls the owner token)
    let old = s(&format!("vezha.tunnel-out.{SESSION}.terminal-data"));
    assert_eq!(
        Subjects::parse_tunnel_out(&old, SESSION).unwrap().owner,
        None
    );
    let long = s(&format!("vezha.tunnel-out.{SESSION}.k.a.b"));
    assert_eq!(
        Subjects::parse_tunnel_out(&long, SESSION)
            .unwrap()
            .owner
            .as_deref(),
        Some("a.b")
    );
    let mode = Subjects::tunnel_mode(SESSION, id).unwrap();
    assert_eq!(
        Subjects::parse_tunnel_mode(&mode),
        Some((SESSION.to_string(), id))
    );
}

#[test]
fn a_server_id_has_one_spelling_in_a_subject() {
    // `Uuid::parse_str` takes these; the registry does not (the backend's `admit_mode_message` has the same rule)
    for spelling in [
        "11111111222233334444555555555555",
        "{11111111-2222-3333-4444-555555555555}",
        "urn:uuid:11111111-2222-3333-4444-555555555555",
        "AAAAAAAA-2222-3333-4444-555555555555",
    ] {
        if let Ok(subject) = Subject::new(format!("vezha.cmd.{spelling}")) {
            assert_eq!(Subjects::parse_cmd(&subject), None, "{spelling}");
        }
    }
    assert_eq!(
        Subjects::parse_cmd(&s("vezha.cmd.aaaaaaaa-2222-3333-4444-555555555555")),
        Some(Uuid::parse_str("aaaaaaaa-2222-3333-4444-555555555555").unwrap())
    );
}

// ---- the kinds contract

mod kinds_contract {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;

    use super::server;
    use crate::subjects::{Seal, Subjects};
    use crate::testing::{InMemoryBus, block_on, port_contract_event_bus_kinds};
    use crate::{BusError, EventBus, Subject, SubjectPattern, Subscription};

    #[test]
    fn the_double_passes_the_kinds_contract() {
        block_on(port_contract_event_bus_kinds(&InMemoryBus::new(), server()));
    }

    /// A bus that changes the payload of the SEALED subjects only (an adapter whose seal and open do not match).
    struct MangleSealed(InMemoryBus);

    #[async_trait]
    impl EventBus for MangleSealed {
        async fn publish(&self, subject: &Subject, payload: Bytes) -> Result<(), BusError> {
            let payload = if Subjects::seal_of(subject) == Seal::Sealed {
                let mut changed = payload.to_vec();
                changed.push(0x5a);
                Bytes::from(changed)
            } else {
                payload
            };
            self.0.publish(subject, payload).await
        }
        async fn request(&self, s: &Subject, p: Bytes, t: Duration) -> Result<Bytes, BusError> {
            self.0.request(s, p, t).await
        }
        async fn subscribe(
            &self,
            pattern: &SubjectPattern,
        ) -> Result<Box<dyn Subscription>, BusError> {
            self.0.subscribe(pattern).await
        }
    }

    #[test]
    fn the_kinds_contract_notices_a_bus_that_breaks_the_payload_of_a_sealed_kind() {
        let broken = MangleSealed(InMemoryBus::new());
        let caught = catch_unwind(AssertUnwindSafe(|| {
            block_on(port_contract_event_bus_kinds(&broken, server()));
        }))
        .expect_err("the suite must fail");
        let text = caught.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(text.contains("sealed or not"), "{text}");
    }
}
