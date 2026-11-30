//! VEZHA-36 O1a: the subject registry (`vezha_application::Subjects`) and the adapter's sealer (`nats_auth::adapter_sealer::AuthSealer`)
//! against the code that is in the backend today. The golden bytes and the counts of the literals are in `nats_wire_golden_tests`;
//! this file shows that the NEW code spells and seals what the OLD code does.

use std::sync::Arc;

use bytes::Bytes;
use uuid::Uuid;
use vezha_application::{Sealer, Subject, Subjects};

use crate::nats_auth::adapter_sealer::AuthSealer;
use crate::nats_auth::{ENVELOPE_MAGIC, ENVELOPE_OVERHEAD, NatsAuth, global};
use crate::nats_wire_golden_tests::{GOLDEN, SERVER, SESSION, key, unhex};

fn server() -> Uuid {
    Uuid::parse_str(SERVER).unwrap()
}

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

#[test]
fn the_registry_builders_spell_what_the_backend_constants_and_functions_spell() {
    assert_eq!(
        Subjects::telemetry_accepted().as_str(),
        crate::alert_pipeline::TELEMETRY_SUBJECT
    );
    // (O1b: the backend no longer spells these: the constants are the test stub's, written out as the old code spelled them)
    assert_eq!(
        Subjects::alert_rules_changed().as_str(),
        crate::nats_stub::RULES_CHANGED_SUBJECT
    );
    assert_eq!(
        Subjects::presence().as_str(),
        crate::nats_stub::PRESENCE_SUBJECT
    );
    assert_eq!(
        Subjects::tunnel_mode(SESSION, server()).unwrap().as_str(),
        format!("vezha.tunnel-mode.{SESSION}.{}", server())
    );
    assert_eq!(
        Subjects::tunnel_mode_session(SESSION).unwrap().as_str(),
        format!("vezha.tunnel-mode.{SESSION}.>")
    );
}

#[test]
fn the_registry_builders_spell_what_the_inline_formats_of_the_source_spell() {
    // the formats below are the ones `the_inline_subject_formats_of_the_production_source_are_these_and_this_many` counts in the
    // source; evaluated here with the same ids, they must equal the builders
    let (server_id, session_id, kind) = (server(), SESSION, "terminal-data");
    assert_eq!(
        Subjects::cmd(server_id).as_str(),
        format!("vezha.cmd.{server_id}")
    );
    assert_eq!(
        Subjects::config(server_id).as_str(),
        format!("vezha.config.{server_id}")
    );
    assert_eq!(
        Subjects::tunnel_to_agent_all(server_id).as_str(),
        format!("vezha.tunnel.{server_id}.>")
    );
    assert_eq!(
        Subjects::tunnel_out(session_id, kind, server_id)
            .unwrap()
            .as_str(),
        format!("vezha.tunnel-out.{session_id}.{kind}.{server_id}")
    );
    assert_eq!(
        Subjects::tunnel_out_session(session_id).unwrap().as_str(),
        format!("vezha.tunnel-out.{session_id}.>")
    );
    for suffix in [
        "start-terminal",
        "stop-terminal",
        "terminal-data",
        "terminal-resize",
        "vnc",
    ] {
        assert_eq!(
            Subjects::tunnel_to_agent(server_id, session_id, suffix)
                .unwrap()
                .as_str(),
            format!("vezha.tunnel.{server_id}.to-agent.{session_id}.{suffix}")
        );
    }
    // the plain subjects the publishers write as literals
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
fn the_golden_subjects_are_each_what_the_registry_builds_and_parses_back() {
    let id = server();
    assert_eq!(GOLDEN[0].1, Subjects::cmd(id).as_str());
    assert_eq!(GOLDEN[3].1, Subjects::config(id).as_str());
    assert_eq!(
        GOLDEN[2].1,
        Subjects::tunnel_to_agent(id, SESSION, "stop-terminal")
            .unwrap()
            .as_str()
    );
    assert_eq!(
        GOLDEN[4].1,
        Subjects::tunnel_out(SESSION, "terminal-data", id)
            .unwrap()
            .as_str()
    );
    assert_eq!(
        GOLDEN[5].1,
        Subjects::tunnel_mode(SESSION, id).unwrap().as_str()
    );
    assert_eq!(Subjects::parse_cmd(&subject(GOLDEN[0].1)), Some(id));
}

#[test]
fn the_registry_reads_a_mode_subject_as_the_backend_does() {
    // `admit_mode_message` refuses a subject that is not `<prefix><session>.<canonical server id>` as `ModeRefusal::Subject`; the
    // registry's parse must agree on each of these
    let id = server();
    let cases = [
        (format!("vezha.tunnel-mode.{SESSION}.{SERVER}"), true),
        (
            format!("vezha.tunnel-mode.{SESSION}.{}", SERVER.replace('-', "")),
            false,
        ),
        // the digits-only SERVER has no letter to upper-case: use an id with letters, which is not `expected_server` either
        (
            format!(
                "vezha.tunnel-mode.{SESSION}.{}",
                "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
            ),
            false,
        ),
        (format!("vezha.tunnel-mode.{SESSION}.not-a-uuid"), false),
    ];
    for (text, readable) in cases {
        let parsed = Subjects::parse_tunnel_mode(&subject(&text));
        assert_eq!(parsed.is_some(), readable, "{text}");
        let admitted = crate::terminal_audit_mode::admit_mode_message(&text, SESSION, id, &[1]);
        assert_eq!(
            admitted.is_ok(),
            readable,
            "{text}: the backend and the registry agree"
        );
    }
}

#[test]
fn the_adapters_sealer_makes_the_envelope_the_call_sites_make_and_opens_it() {
    let auth = Arc::new(NatsAuth::new(key()));
    let sealer = AuthSealer::with_auth(Some(auth.clone()));
    let cmd = Subjects::cmd(server());
    let inbox = subject("_INBOX.sealer0001");
    let sealed = sealer.seal(
        &cmd,
        Some(&inbox),
        Bytes::from_static(b"{\"command_type\":1}"),
    );
    assert_eq!(&sealed[..4], ENVELOPE_MAGIC);
    assert_eq!(sealed.len(), ENVELOPE_OVERHEAD + 18);
    // the receiving side of today (verify_reply on the same key) accepts it, for this subject and reply only
    let receiver = NatsAuth::new(key());
    assert_eq!(
        receiver.verify_reply(cmd.as_str(), Some(inbox.as_str()), &sealed),
        Ok(&b"{\"command_type\":1}"[..])
    );
    let fresh = NatsAuth::new(key());
    assert!(fresh.verify_reply(cmd.as_str(), None, &sealed).is_err());
    // and the sealer opens what the call sites' functions made, as a slice of the received bytes
    let from_site = Bytes::from(auth.sign_reply(cmd.as_str(), None, b"hello"));
    let opener = AuthSealer::with_auth(Some(Arc::new(NatsAuth::new(key()))));
    let opened = opener.open(&cmd, None, from_site.clone()).expect("opens");
    assert_eq!(opened.as_ref(), b"hello");
    assert_eq!(
        opened.as_ptr(),
        from_site[ENVELOPE_OVERHEAD..].as_ptr(),
        "no copy: a slice of the wire bytes"
    );
    // a replay is dropped (the replay memory of the sealer's authentication)
    assert!(opener.open(&cmd, None, from_site).is_none());
}

#[test]
fn the_adapters_sealer_drops_what_the_keyed_receiver_of_today_drops() {
    let sealer = AuthSealer::with_auth(Some(Arc::new(NatsAuth::new(key()))));
    let cmd = Subjects::cmd(server());
    assert!(
        sealer
            .open(&cmd, None, Bytes::from_static(b"{\"command_type\":1}"))
            .is_none(),
        "unsigned"
    );
    assert!(sealer.open(&cmd, None, Bytes::new()).is_none(), "empty");
    let golden = Bytes::from(unhex(GOLDEN[0].4));
    let reply = subject("_INBOX.golden0001");
    assert!(
        sealer.open(&cmd, Some(&reply), golden).is_none(),
        "the golden message is dated 2027-01-15: far outside the 60 s window of the real clock"
    );
}

#[test]
fn an_unkeyed_adapter_sealer_seals_nothing_and_drops_a_keyed_peers_envelope() {
    let sealer = AuthSealer::with_auth(None);
    let cmd = Subjects::cmd(server());
    let inbox = subject("_INBOX.u1");
    assert_eq!(
        sealer
            .seal(&cmd, Some(&inbox), Bytes::from_static(b"{}"))
            .as_ref(),
        b"{}"
    );
    assert_eq!(
        sealer
            .open(&cmd, None, Bytes::from_static(b"{}"))
            .unwrap()
            .as_ref(),
        b"{}"
    );
    assert!(
        sealer
            .open(&cmd, None, Bytes::from(unhex(GOLDEN[0].4)))
            .is_none()
    );
}

#[test]
fn the_process_wide_adapter_sealer_says_what_the_installed_authentication_says() {
    let sealer = AuthSealer::process_wide();
    let cmd = Subjects::cmd(server());
    let sealed = sealer.seal(&cmd, None, Bytes::from_static(b"x"));
    // this binary installs no key unless one of its tests does: whichever it is, the sealer follows `global()`
    if global().is_some() {
        assert_eq!(sealed.len(), ENVELOPE_OVERHEAD + 1);
    } else {
        assert_eq!(sealed.as_ref(), b"x");
    }
}
