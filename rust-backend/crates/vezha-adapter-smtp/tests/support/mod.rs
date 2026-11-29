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

/// The adapter under test, with a BACKSTOP: a send that the bounds under test did not end fails the test after 20 s instead of hanging it
/// (a bound that is missing is exactly what a test of a bound is looking for; without this it would hang for the length of the bound).
pub struct Backstopped(SmtpMailer);

#[async_trait::async_trait]
impl vezha_application::Mailer for Backstopped {
    async fn send(
        &self,
        mail: &Mail,
        limits: MailLimits,
    ) -> Result<(), vezha_application::MailError> {
        tokio::time::timeout(
            Duration::from_secs(20),
            vezha_application::Mailer::send(&self.0, mail, limits),
        )
        .await
        .expect("the bounds of the send did not end it within the 20 s backstop of the test")
    }

    fn is_configured(&self) -> bool {
        self.0.is_configured()
    }
}

pub fn mailer(settings: SmtpSettings) -> Backstopped {
    Backstopped(SmtpMailer::new(settings))
}

/// Settings for a server on 127.0.0.1 with STARTTLS REQUIRED and NO extra root: only the bundled webpki roots are trusted.
pub fn default_settings(server: &Server) -> SmtpSettings {
    SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, FROM)
}

pub fn b64_encode(bytes: &[u8]) -> String {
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

/// Every spelling of the credentials on the wire: the user, the password, `\0user\0pass` and the two as base64 (LOGIN).
pub fn secret_spellings() -> Vec<String> {
    vec![
        USER.to_string(),
        PASS.to_string(),
        b64_encode(format!("\0{USER}\0{PASS}").as_bytes()),
        b64_encode(USER.as_bytes()),
        b64_encode(PASS.as_bytes()),
    ]
}

/// The credentials never crossed the wire in clear: no `AUTH`, and none of their spellings in anything the client sent before TLS.
pub fn assert_no_secret_in_clear(server: &Server) {
    for conn in server.connections() {
        assert!(
            !conn.auth_in_clear(),
            "an AUTH command in clear: {:?}",
            conn.client_lines()
        );
        for ev in &conn.events {
            if let server::Ev::Client { tls: false, line } = ev {
                for secret in secret_spellings() {
                    assert!(!line.contains(&secret), "{secret:?} in clear: {line:?}");
                }
            }
        }
    }
}

/// A loopback port that accepts no connection: its accept queue is full, so a new connection attempt hangs (SYNs are dropped).
/// Returns the listener (keep it alive), the connections that filled the queue (keep them alive) and the address.
pub async fn blackhole() -> (
    tokio::net::TcpListener,
    Vec<tokio::net::TcpStream>,
    std::net::SocketAddr,
) {
    use tokio::net::{TcpSocket, TcpStream};
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("an address"))
        .expect("bind");
    let listener = socket.listen(1).expect("listen with a backlog of 1");
    let addr = listener.local_addr().expect("the address");
    let mut fillers = Vec::new();
    for _ in 0..16 {
        match tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => fillers.push(stream),
            Ok(Err(e)) => panic!("the premise of the test failed: {e}"),
            Err(_) => return (listener, fillers, addr),
        }
    }
    panic!(
        "the premise of the test failed: the accept queue never filled, a connect always succeeded"
    );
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
