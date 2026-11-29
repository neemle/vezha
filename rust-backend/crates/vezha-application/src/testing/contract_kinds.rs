//! VEZHA-36 O1a: the contract of the bus over the REAL subjects of the backend, sealed kinds and plain kinds alike. The suites of
//! `contract.rs` / `contract_qa.rs` run on a free prefix (`contract.<run>.*`), which the seal policy of the registry never
//! touches (a plain subject); this one publishes on every kind of [`crate::SubjectKind`], so that an adapter that seals shows
//! it round-trips what it seals (and an adapter that does not seal shows the same), and a request on a SEALED subject goes
//! through the sealed reply path.
//!
//! What it cannot show: that the bytes on the wire are sealed for a sealed kind and raw for a plain one. That is a property of
//! the adapter's wire, and the adapter's own tests read the wire with a raw client (`vezha-adapter-nats`, `tests/`).
//!
//! The subjects hold a server id: pass a fresh one (`Uuid::new_v4()` on a real server, so that two runs do not hear each other);
//! the six plain kinds have no id (`vezha.telemetry.accepted` ...), so run this suite against a DISPOSABLE server and one run
//! at a time.

use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use super::exec::run_alongside;
use crate::event_bus::EventBus;
use crate::subjects::{Seal, Subject, SubjectKind, SubjectPattern, Subjects};

/// One concrete subject of every kind, for `server` and a session derived from it.
fn samples(server: Uuid) -> Vec<(SubjectKind, Subject)> {
    let session = format!("s-{}", server.simple());
    SubjectKind::ALL
        .into_iter()
        .map(|kind| {
            let subject = match kind {
                SubjectKind::Cmd => Subjects::cmd(server),
                SubjectKind::TunnelToAgent => {
                    Subjects::tunnel_to_agent(server, &session, "terminal-data")
                        .expect("the contract's session and kind are one token each")
                }
                SubjectKind::TunnelOut => Subjects::tunnel_out(&session, "terminal-data", server)
                    .expect("the contract's session and kind are one token each"),
                SubjectKind::TunnelMode => Subjects::tunnel_mode(&session, server)
                    .expect("the contract's session is one token"),
                SubjectKind::Config => Subjects::config(server),
                SubjectKind::TelemetryAccepted => Subjects::telemetry_accepted(),
                SubjectKind::AlertRulesChanged => Subjects::alert_rules_changed(),
                SubjectKind::Presence => Subjects::presence(),
                SubjectKind::IncidentStarted => Subjects::incident_started(),
                SubjectKind::IncidentResolved => Subjects::incident_resolved(),
                SubjectKind::NotificationRequest => Subjects::notification_request(),
            };
            (kind, subject)
        })
        .collect()
}

/// Every kind of subject of the backend round-trips its payload, the sealed ones and the plain ones alike, and a request on a
/// sealed subject (`cmd`) is answered through the sealed reply. `server` is a server id nobody else uses.
pub async fn port_contract_event_bus_kinds(bus: &dyn EventBus, server: Uuid) {
    // publish -> subscribe on each kind: payload, subject and reply intact; payloads of every shape (empty, binary, large-ish)
    let binary: Vec<u8> = vec![0, 255, 10, 13, 0x1b, 0];
    let bodies: [&[u8]; 3] = [b"", &binary, b"{\"active_collectors\":[10,11]}"];
    for (kind, subject) in samples(server) {
        let name = kind.name();
        let mut sub = bus
            .subscribe(&SubjectPattern::exact(&subject))
            .await
            .unwrap_or_else(|e| panic!("bus kinds: subscribe to {name}: {e}"));
        for body in bodies {
            bus.publish(&subject, Bytes::copy_from_slice(body))
                .await
                .unwrap_or_else(|e| panic!("bus kinds: publish to {name}: {e}"));
            let got = sub
                .next()
                .await
                .unwrap_or_else(|| panic!("bus kinds: {name} delivers"));
            assert_eq!(got.subject, subject, "bus kinds: {name}: the subject");
            assert_eq!(
                got.payload.as_ref(),
                body,
                "bus kinds: {name} ({:?}): the payload of the kind arrives as it was published, sealed or not",
                kind.seal()
            );
            assert_eq!(
                got.reply, None,
                "bus kinds: {name}: a plain publish has no reply"
            );
        }
        sub.unsubscribe()
            .await
            .unwrap_or_else(|e| panic!("bus kinds: unsubscribe from {name}: {e}"));
    }

    // a wildcard subscription over a sealed family opens what its messages carry (the ingress node subscribes to
    // `vezha.tunnel.<server>.>`), and a subject of a sealed family with a shape nobody builds round-trips too: the policy is the
    // family's
    let pattern = Subjects::tunnel_to_agent_all(server);
    let mut family = bus
        .subscribe(&pattern)
        .await
        .expect("bus kinds: subscribe to the family");
    let odd = Subject::new(format!(
        "{}.unexpected",
        pattern.as_str().trim_end_matches(".>")
    ))
    .expect("the contract's subject is valid");
    assert_eq!(
        Subjects::seal_of(&odd),
        Seal::Sealed,
        "bus kinds: the odd subject is in a sealed family"
    );
    let tunnel = Subjects::tunnel_to_agent(server, "wild", "start-terminal")
        .expect("the contract's session and kind are one token each");
    for subject in [&odd, &tunnel] {
        bus.publish(subject, Bytes::from_static(b"family"))
            .await
            .expect("bus kinds: publish to the family");
        let got = family.next().await.expect("bus kinds: the family delivers");
        assert_eq!(
            (&got.subject, got.payload.as_ref()),
            (subject, &b"family"[..]),
            "bus kinds: a sealed family's wildcard subscription gets the opened payload"
        );
    }
    family
        .unsubscribe()
        .await
        .expect("bus kinds: unsubscribe from the family");

    // a request on a sealed subject: the command relay
    let cmd = Subjects::cmd(server);
    let mut responder = bus
        .subscribe(&SubjectPattern::exact(&cmd))
        .await
        .expect("bus kinds: subscribe to cmd");
    let ask = bus.request(
        &cmd,
        Bytes::from_static(b"{\"command_type\":1}"),
        Duration::from_secs(5),
    );
    let answer = async {
        let request = responder
            .next()
            .await
            .expect("bus kinds: the responder sees the command");
        assert_eq!(
            request.payload.as_ref(),
            b"{\"command_type\":1}",
            "bus kinds: the command arrives opened"
        );
        let reply = request
            .reply
            .expect("bus kinds: a command carries a reply subject");
        bus.publish(&reply, Bytes::from_static(b"{\"success\":true}"))
            .await
            .expect("bus kinds: the answer is published to the reply subject");
    };
    let reply = run_alongside(ask, answer).await;
    assert_eq!(
        reply
            .expect("bus kinds: a command on a sealed subject is answered")
            .as_ref(),
        b"{\"success\":true}",
        "bus kinds: the answer to a sealed request reaches the requester opened"
    );
    responder
        .unsubscribe()
        .await
        .expect("bus kinds: unsubscribe from cmd");
}
