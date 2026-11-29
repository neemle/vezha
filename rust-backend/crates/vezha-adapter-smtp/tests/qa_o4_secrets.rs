//! VEZHA-36 O4 QA: no credential, address, subject or body reaches a log line, a `Display` or a `Debug` of the adapter on the TLS paths (the
//! dev's `logs.rs` runs the plaintext loopback only), judged by a capturing subscriber against the independent relay of `qa_support`. A binary of its own:
//! a thread-local subscriber (`set_default`) next to other tests of one binary that log nothing loses events to the callsite interest cache.

mod qa_support;

use qa_support::{FROM, LIMITS, PASS, Relay, USER, mail};
use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::Mailer;

mod capture {
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Clone, Default)]
    pub struct Capture {
        pub lines: Arc<Mutex<Vec<String>>>,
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
        fn new_span(&self, a: &Attributes<'_>) -> Id {
            let mut text = Text(String::new());
            a.record(&mut text);
            self.lines
                .lock()
                .unwrap()
                .push(format!("SPAN {} {}", a.metadata().target(), text.0));
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut text = Text(String::new());
            event.record(&mut text);
            self.lines.lock().unwrap().push(format!(
                "{} {} {}",
                event.metadata().level(),
                event.metadata().target(),
                text.0
            ));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn no_secret_reaches_a_log_line_a_display_or_a_debug_on_the_tls_paths() {
    let cap = capture::Capture::default();
    let _guard = tracing::subscriber::set_default(cap.clone());
    let victim = mail("victim@secret.test", "SECRET-SUBJECT", "SECRET-BODY-123456");
    let mut shown: Vec<String> = Vec::new();
    for mode in ["ok", "inject", "no-starttls", "refuse-starttls"] {
        let relay = Relay::start(mode, &[]);
        for settings in [
            relay.settings("127.0.0.1"),
            SmtpSettings::new("127.0.0.1", relay.port, USER, PASS, FROM),
            relay.settings("localhost"),
        ] {
            shown.push(format!("{settings:?}"));
            let mailer = SmtpMailer::new(settings);
            shown.push(format!("{mailer:?}"));
            let r = mailer.send(&victim, LIMITS).await;
            shown.push(format!("{r:?}"));
            if let Err(e) = &r {
                shown.push(e.to_string());
            }
        }
    }
    // before the network: the sender, the recipient, the build
    let mailer = SmtpMailer::new(SmtpSettings::new(
        "127.0.0.1",
        9,
        USER,
        PASS,
        "not an address",
    ));
    shown.push(format!("{:?}", mailer.send(&victim, LIMITS).await));
    shown.push(format!(
        "{:?}",
        SmtpMailer::new(SmtpSettings::new("127.0.0.1", 9, USER, PASS, FROM))
            .send(&mail("bad\r\nBcc: x@y.test", "s", "b"), LIMITS)
            .await
    ));
    let secrets: Vec<String> = vec![
        USER.to_string(),
        PASS.to_string(),
        "noreply@vezha.test".into(),
        "victim".into(),
        "secret.test".into(),
        "SECRET-SUBJECT".into(),
        "SECRET-BODY".into(),
        b64(format!("\0{USER}\0{PASS}").as_bytes()),
        b64(USER.as_bytes()),
        b64(PASS.as_bytes()),
    ];
    let lines = cap.lines.lock().unwrap().clone();
    assert!(
        !lines.is_empty(),
        "the adapter logged nothing at all: the capture is broken"
    );
    for text in lines.iter().chain(shown.iter()) {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{secret:?} in {text:?}");
        }
    }
}
