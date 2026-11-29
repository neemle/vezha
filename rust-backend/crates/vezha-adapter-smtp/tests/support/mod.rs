//! Shared by the test files of the crate: the recording server, the test CA, the reader of what was stored.
#![allow(dead_code)] // each test file uses a part of it

use std::time::Duration;

use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::{Mail, MailLimits};

pub mod mime;
pub mod pki;
pub mod server;

#[allow(unused_imports)] // each test file uses a part of it
pub use server::{Act, Script, Server};

/// The credentials every test logs in with.
pub const USER: &str = "relay-user";
pub const PASS: &str = "relay-pass-S3cret";
pub const FROM: &str = "Vezha <noreply@vezha.test>";

pub const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(10),
};

pub fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    }
}

/// Settings for a server on this machine WITHOUT TLS (the loopback-plaintext mode).
pub fn plain_settings(server: &Server) -> SmtpSettings {
    SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, FROM).plaintext_loopback_for_tests()
}

/// Settings for a STARTTLS server that holds a certificate of `ca` for 127.0.0.1.
pub fn tls_settings(server: &Server, ca: &pki::Ca) -> SmtpSettings {
    SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, FROM).with_extra_root_der(ca.der())
}

pub fn mailer(settings: SmtpSettings) -> SmtpMailer {
    SmtpMailer::new(settings)
}

/// A server with the certificate of a fresh CA for 127.0.0.1, and the CA.
pub async fn tls_server(tune: impl FnOnce(&mut Script)) -> (Server, pki::Ca) {
    let ca = pki::Ca::new("recording smtp test CA");
    let config = ca.server_config(Some("127.0.0.1".parse().expect("an address")), None);
    let mut script = Script::starttls(config);
    tune(&mut script);
    (Server::start(script).await, ca)
}

/// What the recording server stored, as the `Mail`s of the contract suite (to, subject, body).
pub fn delivered(server: &Server) -> Vec<Mail> {
    server
        .received()
        .iter()
        .map(|r| {
            let parsed = mime::parse(&r.data);
            Mail {
                to: parsed.header("To").unwrap_or_default().to_string(),
                subject: parsed.subject(),
                // the transport ends the data with CRLF . CRLF: the CRLF before the dot is the transport's, not the body's
                body: {
                    let text = parsed.body_text();
                    text.strip_suffix("\r\n").unwrap_or(&text).to_string()
                },
            }
        })
        .collect()
}
