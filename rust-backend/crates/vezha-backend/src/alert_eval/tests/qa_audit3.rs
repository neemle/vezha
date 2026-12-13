//! AUDIT-3 QA (VEZHA-208), finding F5: the display cap of an alert group's name in a notice, on the names the dev's tests do not use (combining
//! marks, joiner sequences, flags, bidi controls, whitespace), at and around the bound, and the cut name through the REAL adapter to a relay
//! stub (a name the API accepts, or one the display cut, must never make a mail the adapter refuses). A child module of the evaluator tests.

use std::borrow::Cow;

use super::*;
use crate::alert_eval::group_name::{
    GROUP_NAME_DISPLAY_CHARS, display_group_name, group_met_notice, group_name_too_long,
    group_still_met_notice,
};
use crate::mail_stub::{SmtpConfig, SmtpStub};
use vezha_application::MailLimits;

const ELLIPSIS: char = '\u{2026}';

/// Units that are one character on screen and several scalar values (or none, or a joiner): the cut is by scalar value, so these show where
/// it falls.
fn units() -> Vec<(&'static str, &'static str)> {
    vec![
        ("combining acute on e", "e\u{301}"),
        ("lone combining mark", "\u{301}"),
        (
            "family emoji (ZWJ sequence of 7)",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{200d}\u{1f466}",
        ),
        ("regional indicator pair (a flag)", "\u{1f1fa}\u{1f1e6}"),
        ("skin tone", "\u{1f44d}\u{1f3fd}"),
        ("variation selector", "\u{2764}\u{fe0f}"),
        ("right-to-left override", "\u{202e}"),
        ("zero width joiner alone", "\u{200d}"),
        ("zero width space", "\u{200b}"),
        ("byte order mark", "\u{feff}"),
        ("line separator", "\u{2028}"),
        ("tag character", "\u{e0041}"),
        ("space", " "),
        ("tab", "\t"),
        ("carriage return and line feed", "\r\n"),
        ("NUL", "\0"),
    ]
}

#[test]
fn the_cut_keeps_the_scalar_values_of_the_name_whatever_they_are() {
    for (what, unit) in units() {
        let per = unit.chars().count();
        for total in [255usize, 256, 257, 258, 300, 1000] {
            // a name of about `total` scalar values made of whole units, and the same name plus one more character
            let n_units = total.div_ceil(per);
            let name = unit.repeat(n_units);
            let chars = name.chars().count();
            let shown = display_group_name(&name);
            if chars <= GROUP_NAME_DISPLAY_CHARS {
                assert_eq!(shown, name.as_str(), "{what}: {chars} chars: shown whole");
                assert!(matches!(shown, Cow::Borrowed(_)), "{what}: no copy");
            } else {
                assert_eq!(
                    shown.chars().count(),
                    GROUP_NAME_DISPLAY_CHARS,
                    "{what}: {chars} chars"
                );
                assert!(shown.ends_with(ELLIPSIS), "{what}");
                let kept: String = shown.chars().take(GROUP_NAME_DISPLAY_CHARS - 1).collect();
                let own: String = name.chars().take(GROUP_NAME_DISPLAY_CHARS - 1).collect();
                assert_eq!(
                    kept, own,
                    "{what}: the first 255 scalar values are the name's own"
                );
            }
            // idempotent: what a notice shows is shown as it is by a second pass
            let again = display_group_name(&shown);
            assert_eq!(again, shown.as_ref(), "{what}: idempotent");
            assert!(
                matches!(again, Cow::Borrowed(_)),
                "{what}: second pass copies nothing"
            );
        }
    }
}

#[test]
fn the_bound_is_in_scalar_values_not_in_grapheme_clusters_and_the_api_bound_agrees() {
    // 200 flags are 400 scalar values: refused by the API (and shown cut); 100 flags are 200 and accepted
    let flag = "\u{1f1fa}\u{1f1e6}";
    assert!(group_name_too_long(&flag.repeat(101)), "202 scalar values");
    assert!(!group_name_too_long(&flag.repeat(100)), "200 scalar values");
    // a 200-scalar name (the most the API takes) is never cut by the display
    for (what, unit) in units() {
        let name: String = unit.chars().cycle().take(200).collect();
        assert!(!group_name_too_long(&name), "{what}");
        assert_eq!(display_group_name(&name), name.as_str(), "{what}");
    }
    // the exact boundary of the display: 256 whole, 257 cut, and the empty and white-space names are shown as they are
    assert_eq!(display_group_name(&"x".repeat(256)).chars().count(), 256);
    assert!(display_group_name(&"x".repeat(257)).ends_with(ELLIPSIS));
    assert_eq!(display_group_name(""), "");
    assert_eq!(display_group_name("   "), "   ");
    assert_eq!(display_group_name("\n\n"), "\n\n");
    let spaces = display_group_name(&" ".repeat(400)).into_owned();
    assert_eq!(
        spaces.chars().count(),
        256,
        "400 spaces: 255 spaces and the ellipsis"
    );
}

#[test]
fn a_name_that_is_nothing_but_white_space_or_marks_still_gives_a_notice_with_the_server_in_it() {
    for name in ["", "   ", "\n", "\u{301}"] {
        let (subject, text) = group_met_notice("web-01", name, "Critical");
        assert!(subject.starts_with("Alert Group:"), "{subject:?}");
        assert!(text.contains("Server web-01"), "{text:?}");
        let (subject, text) = group_still_met_notice("web-01", name, "Warning", "1h");
        assert!(subject.contains("(1h)") && text.contains("still met"));
    }
}

/// N2 (QA of AUDIT-3, fixed in AUDIT-4): a bare IPv6 address as the domain of a channel's address. lettre 0.11.24 refused these at the parse; the
/// adapter's literal check saw only `[`, so with 0.11.26 the backend's own check let those that hold a `.` through (`a@::ffff:1.2.3.4`). The pin
/// of AUDIT-3 is flipped: every bare IPv6 domain is refused, the bare IPv4 domain and the bracketed literals keep their answers.
#[test]
fn the_backend_address_check_refuses_a_bare_ipv6_domain() {
    use crate::channel_config::is_mailable_address;
    let answers: Vec<(&str, bool)> = [
        "a@::1",
        "a@2001:db8::1",
        "a@::ffff:1.2.3.4",
        "a@[::ffff:1.2.3.4]",
        "a@[1.2.3.4]",
        "a@1.2.3.4",
        "Name <a@::ffff:1.2.3.4>",
        "a@fe80::1.2",
        "a@1:2:3:4:5:6:1.2.3.4",
    ]
    .iter()
    .map(|a| (*a, is_mailable_address(a)))
    .collect();
    assert_eq!(
        answers,
        vec![
            ("a@::1", false),
            ("a@2001:db8::1", false),
            ("a@::ffff:1.2.3.4", false),
            ("a@[::ffff:1.2.3.4]", false),
            ("a@[1.2.3.4]", false),
            ("a@1.2.3.4", true),
            ("Name <a@::ffff:1.2.3.4>", false),
            ("a@fe80::1.2", false),
            ("a@1:2:3:4:5:6:1.2.3.4", false),
        ]
    );
}

/// The names a Manager can store through the API (at most 200 characters) and the longest a notice shows (256), of every width and with every
/// character that has a meaning in a mail, as the subject and the body of the REAL notice go through the REAL adapter to a relay stub: the mail
/// is built, accepted once, with one recipient and no header the name could have added.
#[tokio::test]
async fn a_group_name_of_any_shape_at_the_bounds_never_makes_a_mail_the_adapter_refuses() {
    let stub = SmtpStub::start().await;
    let mailer = SmtpConfig {
        host: "127.0.0.1".to_string(),
        port: stub.port(),
        user: String::new(),
        pass: String::new(),
        from: "Vezha <noreply@vezha.test>".to_string(),
    }
    .mailer();
    let limits = MailLimits {
        connect_timeout: std::time::Duration::from_secs(2),
        total_timeout: std::time::Duration::from_secs(10),
    };
    let mut names: Vec<(String, String)> = Vec::new();
    for (what, unit) in units() {
        // 200 characters (the API bound) and 1 000 (a stored name the display cuts to 256)
        for chars in [200usize, 1000] {
            let name: String = unit.chars().cycle().take(chars).collect();
            names.push((format!("{what} x {chars}"), name));
        }
    }
    for (what, name) in [
        ("emoji", "\u{1f600}".repeat(256)),
        ("two-octet", "\u{e9}".repeat(256)),
        ("three-octet", "\u{20ac}".repeat(256)),
        ("quotes", "\"".repeat(256)),
        ("backslashes", "\\".repeat(256)),
        ("angle brackets", "<>".repeat(128)),
        (
            "a header line in the name",
            "Bcc: x@y.test\r\nX-A: b\r\n".repeat(20),
        ),
        (
            "a header line after a line feed",
            format!("a\nBcc: x@y.test\nSubject: s{}", "z".repeat(300)),
        ),
        ("a MIME header", "MIME-Version: 2.0\r\n".repeat(20)),
        ("dot-stuffing", format!(".\r\n.\r\n{}", "x".repeat(300))),
        ("an end of data", "\r\n.\r\nQUIT\r\n".repeat(30)),
    ] {
        names.push((what.to_string(), name));
    }
    let mut expected = 0usize;
    for (what, name) in &names {
        let (subject, text) = group_met_notice("web-01", name, "Critical");
        let body = notice_body(&text, Uuid::nil(), Uuid::nil());
        let mail = crate::mail_for("ops@vezha.test", &subject, &body);
        mailer
            .send(&mail, limits)
            .await
            .unwrap_or_else(|e| panic!("{what}: the adapter refused the notice: {e:?}"));
        expected += 1;
        let (subject, text) = group_still_met_notice("web-01", name, "Warning", "1h");
        let body = notice_body(&text, Uuid::nil(), Uuid::nil());
        let mail = crate::mail_for("ops@vezha.test", &subject, &body);
        mailer
            .send(&mail, limits)
            .await
            .unwrap_or_else(|e| panic!("{what}: the adapter refused the repeat notice: {e:?}"));
        expected += 1;
    }
    let messages = stub.messages();
    assert_eq!(messages.len(), expected, "every notice was accepted once");
    for message in &messages {
        assert_eq!(message.rcpt_to.len(), 1, "{:?}", message.rcpt_to);
        let head = message.data.split("\r\n\r\n").next().unwrap();
        for line in head.split("\r\n") {
            let name = line.split(':').next().unwrap().to_ascii_lowercase();
            if !line.starts_with(' ') && !line.starts_with('\t') {
                assert!(
                    [
                        "from",
                        "to",
                        "subject",
                        "content-type",
                        "content-transfer-encoding",
                        "mime-version",
                        "date"
                    ]
                    .contains(&name.as_str()),
                    "a header the name made: {line:?}"
                );
            }
        }
    }
}
