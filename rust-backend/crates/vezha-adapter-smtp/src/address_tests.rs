//! `parse_mailbox`: what the backend reads an address with. It is the sender's own parser, so the test that matters is the AGREEMENT: for every
//! text, the parser accepts it exactly when the sender can build a message for it (the recipient is read, and the finished message passes its checks).

use vezha_application::Mail;

use crate::message::build_checked;
use crate::{ParsedMailbox, parse_mailbox};

fn parsed(user: &str, domain: &str) -> Option<ParsedMailbox> {
    Some(ParsedMailbox {
        user: user.to_string(),
        domain: domain.to_string(),
    })
}

#[test]
fn a_mailbox_is_its_address_part_as_written() {
    assert_eq!(parse_mailbox("ops@vezha.test"), parsed("ops", "vezha.test"));
    assert_eq!(
        parse_mailbox("Name <Ops@Vezha.Test>"),
        parsed("Ops", "Vezha.Test"),
        "a display name is not part of the address, the case is kept"
    );
    assert_eq!(
        parse_mailbox("\"Doe, Jane\" <jane@vezha.test>"),
        parsed("jane", "vezha.test")
    );
    assert_eq!(
        parse_mailbox("a+tag@vezha.test"),
        parsed("a+tag", "vezha.test"),
        "nothing is folded here: the callers fold what their own key needs"
    );
    assert_eq!(
        parse_mailbox("\"quoted local\"@vezha.test"),
        parsed("\"quoted local\"", "vezha.test")
    );
    assert_eq!(
        parse_mailbox("a@b\u{fc}cher.example"),
        parsed("a", "b\u{fc}cher.example"),
        "an internationalised domain keeps its Unicode spelling"
    );
}

#[test]
fn what_the_sender_would_refuse_is_no_mailbox() {
    for text in [
        "",
        " ",
        "not an address",
        "a@b@c.test",
        "a@x.test, b@x.test",
        "a@x.test\r\nBcc: e@x.test",
        "@x.test",
        "a@",
        "a@.test",
        "a@x..test",
        // an address literal: refused with lettre 0.11.24 (the recipient was lost on the way back from the headers), kept refused
        // explicitly in `message::build_message` since lettre 0.11.26 reads literals back (AUDIT-2)
        "ops@[1.2.3.4]",
        "a@[IPv6:::1]",
    ] {
        assert_eq!(parse_mailbox(text), None, "{text:?}");
    }
}

/// What the parser does NOT refuse, said plainly (the reason the backend's `is_mailable_address` refuses a control character itself, before it
/// asks the parser): a line break or a tab AROUND an otherwise good address is part of nothing the parser reads, so the text is a mailbox.
/// The sender builds a message for it (the header writer encodes it), which is why the two agree below; only the backend's own rule keeps such
/// a text from being stored.
#[test]
fn the_parser_is_lenient_about_white_space_around_an_address() {
    for text in ["a@x.test\n", "a@x.test\t", "\ta@x.test"] {
        assert_eq!(parse_mailbox(text), parsed("a", "x.test"), "{text:?}");
    }
}

/// The agreement with the sender, over a spread of texts: `parse_mailbox` accepts a text exactly when `build_checked` does not refuse it as the
/// recipient (`InvalidTo`). A parser of its own would be the second parser this export exists to avoid.
#[test]
fn the_parser_and_the_sender_agree_on_every_text() {
    let texts = [
        "ops@vezha.test",
        "Name <a@x.test>",
        "\"Name, With Comma\" <a@x.test>",
        "Name <a@x.test",
        "<a@x.test>",
        "a@x.test>",
        "\"quoted local\"@x.test",
        "\"quoted@at\"@x.test",
        "a+tag+more@x.test",
        ".a@x.test",
        "a.@x.test",
        "a..b@x.test",
        "a@x",
        "a@x.test.",
        "a@b\u{fc}cher.example",
        "a@b\u{fc}cher.example.",
        "\u{43f}@\u{43f}.test",
        "a@[127.0.0.1]",
        "a@[IPv6:::1]",
        "a b@x.test",
        "a\tb@x.test",
        "a@x.test\u{a0}",
        "\u{a0}a@x.test",
        "a@x.test\u{2028}",
        "<a@x.test> trailing",
        "(comment) a@x.test",
        "a@x.test (comment)",
        "",
        "@",
        "a@@x.test",
    ];
    for text in texts {
        let mail = Mail {
            to: text.to_string(),
            subject: "s".to_string(),
            body: "b".to_string(),
        };
        // (O4b QA, D2: a refusal of the FINISHED message, `BuildMessage`, counts too: the backend must not store what the sender cannot send)
        let sender_accepts = build_checked("Vezha <noreply@vezha.test>", &mail).is_ok();
        assert_eq!(
            parse_mailbox(text).is_some(),
            sender_accepts,
            "the parser and the sender disagree on {text:?}"
        );
    }
}

/// VEZHA-36 O4b QA, D2: a display name so long that the `To:` line passes 998 octets is a mailbox to lettre's parser and a message the sender
/// REFUSES (`BuildMessage`: the notification worker dead-letters it, `send-otp` answers `0x00FF000A`). The backend stores what `parse_mailbox`
/// accepts, so `parse_mailbox` says no to it. The boundary is the sender's, found by growing the name: the parser and the sender flip at the same
/// length, once, and a non-ASCII name (folded into encoded words by the header writer) never reaches it.
#[test]
fn a_name_that_makes_the_to_line_pass_998_octets_is_no_mailbox_and_the_boundary_is_the_senders() {
    let mut flipped_at = None;
    let mut last = true;
    for n in 900..1100 {
        let text = format!("{} <a@x.test>", "N".repeat(n));
        let mail = Mail {
            to: text.clone(),
            subject: "s".to_string(),
            body: "b".to_string(),
        };
        let builds = build_checked("Vezha <noreply@vezha.test>", &mail).is_ok();
        assert_eq!(parse_mailbox(&text).is_some(), builds, "{n} octets of name");
        if builds != last {
            assert!(flipped_at.is_none(), "one boundary only");
            flipped_at = Some(n);
            last = builds;
        }
    }
    let at = flipped_at.expect("the boundary lies between 900 and 1100 octets");
    assert!(
        (975..=995).contains(&at),
        "'To: ' + the name + ' <a@x.test>' passes 998 octets: {at}"
    );
    // a long NON-ASCII name is folded and stays a mailbox, a long quoted one is the same case as the plain one
    assert!(parse_mailbox(&format!("{} <a@x.test>", "\u{416}".repeat(3000))).is_some());
    assert!(parse_mailbox(&format!("\"{}\" <a@x.test>", "q".repeat(1000))).is_none());
    assert!(parse_mailbox("Ops Team <ops@x.test>").is_some());
}
