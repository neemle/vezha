//! VEZHA-36 O1a QA: the `[[ignore]]` of the arch gate (`infra-literal-nats`, the file `subjects/registry.rs`) is a BLANKET over that
//! file: a new `"vezha.<family>..."` literal added there is invisible to the gate. These tests are the net under it: the families the
//! file spells in code are exactly the families of the kinds, and the seal decision of each family is its kinds' decision (a family
//! added without a decision would be PLAIN, because `Subjects::seal_of` defaults to plain: a sensitive family on the wire in the
//! clear).

use std::collections::BTreeSet;

use uuid::Uuid;

use crate::subjects::{Seal, Subject, SubjectKind, Subjects};

fn samples() -> Vec<(SubjectKind, Subject)> {
    let id = Uuid::nil();
    SubjectKind::ALL
        .into_iter()
        .map(|kind| {
            let subject = match kind {
                SubjectKind::Cmd => Subjects::cmd(id),
                SubjectKind::TunnelToAgent => Subjects::tunnel_to_agent(id, "s", "k").unwrap(),
                SubjectKind::TunnelOut => Subjects::tunnel_out("s", "k", id).unwrap(),
                SubjectKind::TunnelMode => Subjects::tunnel_mode("s", id).unwrap(),
                SubjectKind::Config => Subjects::config(id),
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

fn family_of(subject: &Subject) -> String {
    subject.as_str().split('.').nth(1).unwrap().to_string()
}

#[test]
fn qa_the_registry_file_spells_exactly_the_families_of_its_kinds() {
    let source = include_str!("subjects/registry.rs");
    // code lines only: the doc comments name every family on purpose
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut spelled = BTreeSet::new();
    let mut rest = code.as_str();
    while let Some(at) = rest.find("\"vezha.") {
        let after = &rest[at + "\"vezha.".len()..];
        let family: String = after
            .chars()
            .take_while(|c| !matches!(c, '.' | '"' | '{'))
            .collect();
        spelled.insert(family);
        rest = after;
    }
    let of_kinds: BTreeSet<String> = samples().iter().map(|(_, s)| family_of(s)).collect();
    assert_eq!(
        spelled, of_kinds,
        "registry.rs spells a family that no SubjectKind has (or a kind has no literal): the arch gate does not look inside this \
         file (the [[ignore]] is a blanket), so a new family needs a SubjectKind, a seal decision and a golden test HERE"
    );
}

#[test]
fn qa_the_seal_decision_of_every_family_is_the_decision_of_its_kinds_and_never_mixed() {
    let mut by_family: std::collections::BTreeMap<String, BTreeSet<&'static str>> =
        Default::default();
    for (kind, subject) in samples() {
        // the kind's own builder and the policy of `seal_of` agree
        assert_eq!(
            Subjects::seal_of(&subject),
            kind.seal(),
            "{}: seal_of disagrees with the kind",
            kind.name()
        );
        by_family.entry(family_of(&subject)).or_default().insert(
            match kind.seal() {
                Seal::Sealed => "sealed",
                Seal::Plain => "plain",
            },
        );
    }
    for (family, decisions) in &by_family {
        assert_eq!(
            decisions.len(),
            1,
            "the family '{family}' has kinds of both seal decisions: seal_of decides by family and would get one of them wrong"
        );
        // any other shape under the family follows the family
        let odd = Subject::new(format!("vezha.{family}.some.other.shape")).unwrap();
        let want = if decisions.contains("sealed") {
            Seal::Sealed
        } else {
            Seal::Plain
        };
        assert_eq!(Subjects::seal_of(&odd), want, "family '{family}'");
    }
    // the default for a family nobody decided is PLAIN: written down, so that a change of it is a conscious one
    let unknown = Subject::new("vezha.nobody-decided.x").unwrap();
    assert_eq!(Subjects::seal_of(&unknown), Seal::Plain);
}
