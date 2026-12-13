//! AUDIT-4 QA (VEZHA-208), finding N2 of AUDIT-3: the adapter's answer for 106 mailbox shapes aimed at the colon / bracket rule of
//! `message::is_address_literal` (bare and bracketed IPv6, an IPv4 literal, a port, a colon that is not the ASCII one, a colon in the quoted local
//! part and in a display name, group syntax, IDN, a trailing dot, CR / LF / NUL, white space), in three roles (sender, recipient, both), against
//! the answers of lettre 0.11.24 (`qa_audit4_lettre_0_11_24.tsv`: a stand-alone probe crate pinned to `=0.11.24` that runs `from.parse()`,
//! `to.parse()` and `Message::builder()...body()` as `build_message` did before AUDIT-2, run by the QA in a container for THIS corpus). The two
//! files are the data of the tests. The invariant is one-sided: the adapter must never ACCEPT a shape that 0.11.24 refused (the backend's
//! checks were made for the 0.11.24 set); where it refuses a shape that 0.11.24 built, the shape is listed in `KNOWN` with its reason.

use vezha_application::Mail;

use crate::message::{BuildFailure, build_checked, build_message};
use crate::parse_mailbox;

const SHAPES: &str = include_str!("qa_audit4_shapes.txt");
const LETTRE_0_11_24: &str = include_str!("qa_audit4_lettre_0_11_24.tsv");

const FROM: &str = "Vezha <noreply@vezha.test>";
const TO: &str = "a@example.test";

/// `\r \n \t \0 \\ \u{hex}` of the shapes file.
fn unesc(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('u') => {
                assert_eq!(it.next(), Some('{'));
                let mut h = String::new();
                for d in it.by_ref() {
                    if d == '}' {
                        break;
                    }
                    h.push(d);
                }
                out.push(char::from_u32(u32::from_str_radix(&h, 16).unwrap()).unwrap());
            }
            other => panic!("bad escape {other:?}"),
        }
    }
    out
}

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

fn stage_of(from: &str, to: &str) -> &'static str {
    match build_message(from, &mail(to)) {
        Ok(_) => "Ok",
        Err(BuildFailure::InvalidFrom) => "InvalidFrom",
        Err(BuildFailure::InvalidTo) => "InvalidTo",
        Err(BuildFailure::BuildMessage) => "BuildMessage",
    }
}

fn adapter_stage(role: &str, shape: &str) -> &'static str {
    match role {
        "S" => stage_of(shape, TO),
        "R" => stage_of(FROM, shape),
        "B" => stage_of(shape, shape),
        other => panic!("role {other}"),
    }
}

fn shapes() -> Vec<(String, String)> {
    SHAPES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| (l.to_string(), unesc(l)))
        .collect()
}

/// Shapes that lettre 0.11.24 BUILT and the adapter refuses (every role), with the reason. Both are a colon that is not the ASCII one in the
/// domain: lettre 0.11.26's parser is stricter about an internationalised domain that is not a host name (`b：25` was read by 0.11.24 as a
/// host name), so it refuses them itself (the adapter's own check never sees them). The same kind of difference as the full-width brackets of
/// the AUDIT-3 corpus: safe, the adapter refuses where 0.11.24 built.
const KNOWN: &[&str] = &["a@b\\u{ff1a}25", "a@\\u{ff1a}\\u{ff1a}1"];

#[test]
fn the_corpus_has_at_least_sixty_shapes_and_the_probe_covers_each_in_three_roles() {
    let table = shapes();
    assert!(table.len() >= 60, "{}", table.len());
    let rows: Vec<&str> = LETTRE_0_11_24.lines().collect();
    assert_eq!(rows.len(), table.len() * 3, "one row per shape and role");
    for (i, (written, _)) in table.iter().enumerate() {
        for (k, role) in ["S", "R", "B"].iter().enumerate() {
            let cols: Vec<&str> = rows[i * 3 + k].split('\t').collect();
            assert_eq!(cols[0], *role);
            assert_eq!(cols[1], written, "row {}", i * 3 + k);
        }
    }
}

#[test]
fn the_adapter_never_accepts_a_shape_that_lettre_0_11_24_refused_and_answers_with_its_stage() {
    let table = shapes();
    let mut accepted_now = Vec::new();
    let mut other_stage = Vec::new();
    let mut stricter = Vec::new();
    for line in LETTRE_0_11_24.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let (role, written, old) = (cols[0], cols[1], cols[2]);
        let shape = &table.iter().find(|(w, _)| w == written).unwrap().1;
        let now = adapter_stage(role, shape);
        if now == old {
            continue;
        }
        let row = format!("{role}\t{written}\t0.11.24={old}\tadapter={now}");
        if old != "Ok" && now == "Ok" {
            accepted_now.push(row);
        } else if old != "Ok" {
            other_stage.push(row);
        } else {
            stricter.push((written.to_string(), row));
        }
    }
    assert!(
        accepted_now.is_empty(),
        "accepted now, refused by 0.11.24:\n{}",
        accepted_now.join("\n")
    );
    assert!(
        other_stage.is_empty(),
        "refused at another stage than 0.11.24:\n{}",
        other_stage.join("\n")
    );
    // the stricter answers are exactly the listed ones, in each of the three roles
    let unlisted: Vec<&String> = stricter
        .iter()
        .filter(|(w, _)| !KNOWN.contains(&w.as_str()))
        .map(|(_, r)| r)
        .collect();
    assert!(unlisted.is_empty(), "unlisted: {unlisted:#?}");
    assert_eq!(stricter.len(), KNOWN.len() * 3, "{stricter:#?}");
}

/// A colon in the LOCAL part (quoted: RFC 5321 allows it) or in a display name is NOT refused, in any role: the rule is about the domain. The
/// answers are those of lettre 0.11.24 (`Ok`).
#[test]
fn a_colon_in_a_quoted_local_part_or_a_display_name_is_still_built_in_every_role() {
    for shape in [
        "\"a:b\"@example.test",
        "\"::1\"@example.test",
        "\"a@::1\"@example.test",
        "\"a b:c\"@example.test",
        "\"x:y\" <a@example.test>",
    ] {
        for role in ["S", "R", "B"] {
            assert_eq!(adapter_stage(role, shape), "Ok", "{role} {shape}");
        }
        assert!(
            parse_mailbox(shape).is_some(),
            "the parser the backend uses: {shape}"
        );
        let (envelope, _) = build_checked(shape, &mail(shape)).unwrap();
        assert_eq!(envelope.to().len(), 1);
    }
    // the answers are the same as 0.11.24's for the whole group of colon-outside-the-domain shapes (all refused ones too)
    let table = shapes();
    for line in LETTRE_0_11_24.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let shape = &table.iter().find(|(w, _)| w == cols[1]).unwrap().1;
        let domain_has_no_colon = shape
            .rsplit_once('@')
            .is_some_and(|(_, d)| !d.contains(':') && !d.starts_with('['));
        let plain_local_colon = shape.starts_with('"') && domain_has_no_colon;
        if plain_local_colon {
            assert_eq!(adapter_stage(cols[0], shape), cols[2], "{}", cols[1]);
        }
    }
}

/// `parse_mailbox` (the call the backend's address check and the per-domain budgets use) agrees with the sender on every shape: it answers `Some`
/// exactly for the shapes the sender builds as a recipient, and what it returns holds no colon in the domain and no bracket at its start.
#[test]
fn the_parser_of_the_backend_agrees_with_the_sender_on_every_shape() {
    for (written, shape) in shapes() {
        let built = build_checked("probe@vezha.invalid", &mail(&shape)).is_ok();
        let parsed = parse_mailbox(&shape);
        assert_eq!(parsed.is_some(), built, "{written}");
        if let Some(p) = parsed {
            assert!(
                !p.domain.contains(':') && !p.domain.starts_with('['),
                "{written}: {p:?}"
            );
            assert!(
                !p.domain.chars().any(char::is_control) && !p.user.contains('\0'),
                "{written}: {p:?}"
            );
        }
    }
}
