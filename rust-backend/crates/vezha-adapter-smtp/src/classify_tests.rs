//! The class and the text of a failed send, as a table: every combination of what lettre says about an error, against an oracle written here
//! independently of the order of the `if` chain in `classify.rs`.

use vezha_application::MailFailureClass;

use crate::classify::Facts;

fn facts(bits: u8, code: Option<[u8; 3]>) -> Facts {
    Facts {
        permanent: bits & 1 != 0,
        tls: bits & 2 != 0,
        client: bits & 4 != 0,
        transient: bits & 8 != 0,
        timeout: bits & 16 != 0,
        code,
    }
}

/// Today's rule as a priority list: the first line that holds wins (`send_email_classified`'s if / else chain).
fn oracle(f: &Facts) -> MailFailureClass {
    let rules: [(bool, MailFailureClass); 5] = [
        (f.permanent, MailFailureClass::SmtpPermanent),
        (f.tls, MailFailureClass::SmtpSetup),
        (f.client, MailFailureClass::SmtpSetup),
        (f.transient, MailFailureClass::SmtpTransient),
        (f.timeout, MailFailureClass::Timeout),
    ];
    rules
        .into_iter()
        .find(|(holds, _)| *holds)
        .map_or(MailFailureClass::Network, |(_, class)| class)
}

#[test]
fn the_class_follows_todays_order_for_every_combination_of_the_five_facts() {
    for bits in 0u8..32 {
        let f = facts(bits, None);
        assert_eq!(f.class(), oracle(&f), "{f:?}");
    }
}

#[test]
fn the_single_facts_map_to_the_class_words_the_retry_reads() {
    let words = [
        (1, "smtp_permanent"),
        (2, "smtp_setup"),
        (4, "smtp_setup"),
        (8, "smtp_transient"),
        (16, "timeout"),
        (0, "network"),
    ];
    for (bits, word) in words {
        assert_eq!(facts(bits, None).class().as_str(), word, "bits {bits}");
    }
}

#[test]
fn a_five_hundred_wins_over_a_client_flag_and_a_client_flag_over_a_four_hundred() {
    assert_eq!(facts(1 | 4, None).class(), MailFailureClass::SmtpPermanent);
    assert_eq!(facts(4 | 8, None).class(), MailFailureClass::SmtpSetup);
    assert_eq!(facts(8 | 16, None).class(), MailFailureClass::SmtpTransient);
    assert_eq!(facts(2 | 16, None).class(), MailFailureClass::SmtpSetup);
}

#[test]
fn the_text_is_a_fixed_phrase_and_the_three_digits_of_a_reply_code_at_most() {
    assert_eq!(
        facts(1, Some(*b"550")).detail(),
        "failed to send email: the relay refused the mail for good (550)"
    );
    assert_eq!(
        facts(8, Some(*b"451")).detail(),
        "failed to send email: the relay asked to try again later (451)"
    );
    assert_eq!(
        facts(4, None).detail(),
        "failed to send email: the relay could not be used as configured (TLS, authentication or an extension)"
    );
    assert_eq!(
        facts(16, None).detail(),
        "failed to send email: the connection to the relay timed out"
    );
    assert_eq!(
        facts(0, None).detail(),
        "failed to send email: the connection to the relay failed or was dropped"
    );
}

#[test]
fn every_combination_has_a_text_from_the_vocabulary() {
    for bits in 0u8..32 {
        for code in [None, Some(*b"421"), Some(*b"550")] {
            let text = facts(bits, code).detail();
            assert!(text.starts_with("failed to send email: the "), "{text}");
            let tail = text.rsplit_once(" (").map(|(_, t)| t);
            match (code, tail) {
                (Some(c), Some(t)) => assert_eq!(t, format!("{})", String::from_utf8_lossy(&c))),
                (None, tail) => assert!(
                    tail.is_none() || !text.ends_with(')') || text.contains("(TLS"),
                    "{text}"
                ),
                (Some(_), None) => panic!("the code is missing: {text}"),
            }
        }
    }
}
