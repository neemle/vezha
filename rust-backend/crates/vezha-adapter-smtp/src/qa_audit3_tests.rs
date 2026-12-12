//! AUDIT-3 QA (VEZHA-208): the adapter's answer for a corpus of mailbox shapes (`qa_audit3_shapes.txt`: plain, display-name, quoted, IDN, trailing
//! dots, no TLD, angle brackets, address literals in every spelling, bare IP domains, CR / LF / NUL injection), as a SENDER and as a RECIPIENT,
//! against the answers of the pipeline of local main with lettre 0.11.24 (`qa_audit3_lettre_0_11_24.tsv`, produced by a stand-alone probe crate
//! pinned to `=0.11.24` that runs `from.parse()`, `to.parse()` and `Message::builder()...body()` exactly as `build_message` did before AUDIT-2).
//! The two files are DATA of this test; the only legitimate differences are listed in `KNOWN` with their reason.

use vezha_application::Mail;

use crate::message::{BuildFailure, build_checked, build_message};

const SHAPES: &str = include_str!("qa_audit3_shapes.txt");
const LETTRE_0_11_24: &str = include_str!("qa_audit3_lettre_0_11_24.tsv");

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

/// The differences from lettre 0.11.24 that are known, for every role: `(shape as written in the file, the adapter's stage as a prefix of the
/// role's refusal: "Ok" or "Invalid")`, with the reason. Both groups were found by this test (AUDIT-3 QA, finding F9 for the second).
///
/// * `a@［1.2.3.4］` (full-width brackets): lettre 0.11.26 is stricter (internationalised domains must be host names), the adapter refuses
///   where 0.11.24 built: safe.
/// * a BARE IPv6 address as the domain (`a@::1`, `a@2001:db8::1`, `a@::ffff:1.2.3.4`, `a@1::`, `a@::`): 0.11.24 refused them at the parse;
///   0.11.26 reads them as a host name and the adapter's literal check (`starts_with('[')`) does not see them, so they BUILD. PINNED as it is.
const KNOWN: &[(&str, &str)] = &[
    ("a@［1.2.3.4］", "Invalid"),
    ("a@::1", "Ok"),
    ("a@2001:db8::1", "Ok"),
    ("a@fe80::1", "Ok"),
    ("a@::ffff:1.2.3.4", "Ok"),
    ("a@1::", "Ok"),
    ("a@::", "Ok"),
    ("a@1:2:3:4:5:6:7:8", "Ok"),
];

fn shapes() -> Vec<(String, String)> {
    SHAPES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let shape = if l == "<empty>" {
                String::new()
            } else {
                unesc(l)
            };
            (l.to_string(), shape)
        })
        .collect()
}

#[test]
fn the_probe_data_covers_every_shape_in_three_roles() {
    let rows: Vec<&str> = LETTRE_0_11_24.lines().collect();
    assert_eq!(rows.len(), shapes().len() * 3, "one row per shape and role");
    for (i, (written, _)) in shapes().iter().enumerate() {
        for (k, role) in ["S", "R", "B"].iter().enumerate() {
            let cols: Vec<&str> = rows[i * 3 + k].split('\t').collect();
            assert_eq!(cols[0], *role);
            assert_eq!(cols[1], written, "row {}", i * 3 + k);
        }
    }
}

#[test]
fn the_adapter_answers_every_shape_as_lettre_0_11_24_did_except_for_the_listed_ones() {
    let table = shapes();
    let mut unexpected = Vec::new();
    let mut differences = Vec::new();
    for line in LETTRE_0_11_24.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let (role, written, old) = (cols[0], cols[1], cols[2]);
        let shape = &table
            .iter()
            .find(|(w, _)| w == written)
            .unwrap_or_else(|| panic!("{written:?} is not in the shapes file"))
            .1;
        let now = adapter_stage(role, shape);
        if now != old {
            differences.push(format!("{role}\t{written}\t0.11.24={old}\tadapter={now}"));
            if !KNOWN
                .iter()
                .any(|(shape, stage)| *shape == written && now.starts_with(stage))
            {
                unexpected.push(format!("{role}\t{written}\t0.11.24={old}\tadapter={now}"));
            }
        }
    }
    // every listed difference is really there, in each of the three roles (a listed shape that stopped differing is a stale entry)
    assert_eq!(differences.len(), KNOWN.len() * 3, "{differences:#?}");
    assert!(
        unexpected.is_empty(),
        "answers that differ from lettre 0.11.24 and are not listed:\n{}",
        unexpected.join("\n")
    );
}

#[test]
fn a_shape_that_builds_is_one_message_with_one_recipient_and_the_checked_build_agrees() {
    // what `build_message` builds, `build_checked` (the sender's real path) must also build or refuse as a `BuildMessage`, never panic, and what
    // it builds has exactly one envelope sender and one envelope recipient, with no line break in either
    for (written, shape) in shapes() {
        for role in ["S", "R", "B"] {
            let (from, to) = match role {
                "S" => (shape.as_str(), TO),
                "R" => (FROM, shape.as_str()),
                _ => (shape.as_str(), shape.as_str()),
            };
            if let Ok((envelope, bytes)) = build_checked(from, &mail(to)) {
                assert_eq!(envelope.to().len(), 1, "{role} {written:?}");
                let all = format!("{:?} {:?}", envelope.from(), envelope.to());
                assert!(
                    !all.contains("\\r") && !all.contains("\\n") && !all.contains("\\0"),
                    "{role} {written:?}: {all}"
                );
                let head_end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let head = &bytes[..head_end];
                // exactly one To: and one From: line in the head (a folded continuation starts with a space or a tab)
                let lines: Vec<&[u8]> = head.split(|b| *b == b'\n').collect();
                let count = |name: &[u8]| {
                    lines
                        .iter()
                        .filter(|l| {
                            l.len() > name.len() && l[..name.len()].eq_ignore_ascii_case(name)
                        })
                        .count()
                };
                assert_eq!(count(b"to:"), 1, "{role} {written:?}");
                assert_eq!(count(b"from:"), 1, "{role} {written:?}");
                assert_eq!(count(b"bcc:") + count(b"cc:"), 0, "{role} {written:?}");
            }
        }
    }
}
