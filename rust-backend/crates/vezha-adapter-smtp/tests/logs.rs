//! What the adapter logs: a fixed line per outcome (stage and class words), never the recipient, the sender, the subject, the body, the credentials,
//! or anything the relay said. The caller logs what it chooses to (the recipient's domain, as today); the adapter has nothing to add to it.

mod support;

use std::sync::{Arc, Mutex};

use support::{
    Act, LIMITS, PASS, Script, Server, USER, mail, mailer, plain_settings, secret_spellings,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use vezha_application::Mailer;

#[derive(Clone, Default)]
struct Capture {
    lines: Arc<Mutex<Vec<(Level, String)>>>,
}

struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut text = Text(String::new());
        event.record(&mut text);
        let line = format!("{} {}", event.metadata().target(), text.0);
        self.lines
            .lock()
            .unwrap()
            .push((*event.metadata().level(), line));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// What no log line of any outcome may contain.
const BAIT: [&str; 7] = [
    "victim@secret.test",
    "secret.test",
    "SECRET-SUBJECT",
    "SECRET-BODY",
    "BANNER-SECRET",
    "noreply@vezha.test",
    "Vezha",
];

fn assert_clean(lines: &[(Level, String)]) {
    for (_, line) in lines {
        for bait in BAIT
            .iter()
            .map(ToString::to_string)
            .chain(secret_spellings())
            .chain([USER.to_string(), PASS.to_string()])
        {
            assert!(!line.contains(&bait), "{bait:?} in the log line {line:?}");
        }
    }
}

#[tokio::test]
#[ignore = "opens a loopback socket: scripts/ci/adapter-smtp-tests.sh"]
async fn a_delivery_and_every_failure_log_a_fixed_line_and_no_text_of_the_mail_the_relay_or_the_credentials()
 {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let m = |s: &Server| mailer(plain_settings(s));
    let victim = mail("victim@secret.test", "SECRET-SUBJECT", "SECRET-BODY");

    // a delivery
    let ok = Server::start(Script::open()).await;
    m(&ok).send(&victim, LIMITS).await.unwrap();
    let delivered_lines = capture.lines.lock().unwrap().clone();
    assert!(!delivered_lines.is_empty(), "the delivery is logged");
    assert!(
        delivered_lines
            .iter()
            .all(|(level, _)| *level <= Level::DEBUG)
    );
    assert_clean(&delivered_lines);

    // failures at every step, a relay that quotes everything
    let bait_reply = "550 5.1.1 <victim@secret.test> BANNER-SECRET SECRET-SUBJECT SECRET-BODY relay-user relay-pass-S3cret noreply@vezha.test";
    for stage in ["greeting", "ehlo", "auth", "mail", "rcpt", "data", "body"] {
        let mut s = Script::open();
        let act = Act::reply(bait_reply);
        match stage {
            "greeting" => s.greeting = act,
            "ehlo" => s.ehlo = act,
            "auth" => s.auth = act,
            "mail" => s.mail = act,
            "rcpt" => s.rcpt = act,
            "data" => s.data = act,
            _ => s.body = act,
        }
        let server = Server::start(s).await;
        let before = capture.lines.lock().unwrap().len();
        m(&server).send(&victim, LIMITS).await.unwrap_err();
        let lines = capture.lines.lock().unwrap()[before..].to_vec();
        assert!(
            lines.iter().any(|(level, _)| *level == Level::WARN),
            "{stage}: the failure is logged at warn: {lines:?}"
        );
        assert_clean(&lines);
    }

    // failures before the network: the address, the sender, the build
    let server = Server::start(Script::open()).await;
    for bad in [
        mail(
            "victim@secret.test\r\nBcc: e@secret.test",
            "SECRET-SUBJECT",
            "SECRET-BODY",
        ),
        mail(
            "victim@secret.test",
            &"SECRET-SUBJECT".repeat(500),
            "SECRET-BODY",
        ),
    ] {
        m(&server).send(&bad, LIMITS).await.unwrap_err();
    }
    assert_clean(&capture.lines.lock().unwrap());
}
