//! TEST-ONLY in-process SMTP server stub (VEZHA-47).
//!
//! The mail paths (the email verification code of
//! `POST /api/notifications/channels/{id}/send-otp`, and the notification
//! worker) send through the `Mailer` port, which in production is the SMTP
//! adapter (`vezha-adapter-smtp`, VEZHA-36 O4b) over `SMTP_HOST` / `SMTP_PORT`
//! with STARTTLS REQUIRED. Both are read by the production configuration
//! (`AppConfig::from_lookup`), so the tests point them at this stub with
//! `TestApp::builder().config_value("SMTP_HOST", "127.0.0.1")`.
//!
//! One thing cannot be reached by configuration: STARTTLS is REQUIRED and
//! validated against the system roots, and no test CA can be trusted from
//! inside a test. So the composition has ONE `#[cfg(test)]` seam
//! (`mail_stub::loopback_for_tests`, called by `bootstrap::mail::compose_mailer`
//! in test builds only): the settings send in clear and the adapter refuses
//! every host that is not loopback (`RelaySetup`, before a connection), so
//! nothing can leave the process. "Loopback" is exactly `127.0.0.1`, `::1` and
//! the NAME `localhost`; the name is resolved by the system resolver, so it is
//! accepted on trust that `localhost` is local (the tests themselves always use
//! `127.0.0.1`). Everything else is production code: the adapter's message
//! building, credentials, SMTP dialogue and error mapping. What this therefore
//! does NOT cover: the STARTTLS handshake and certificate validation (the
//! adapter's own tests and `notify::mail_e2e_tests` cover them, against
//! relays with a test CA).
//!
//! The stub answers the dialogue `EHLO` (advertising `AUTH PLAIN LOGIN`),
//! `AUTH` (PLAIN with or without an initial response, LOGIN), `MAIL FROM`,
//! `RCPT TO`, `DATA` (until `<CRLF>.<CRLF>`), `RSET`, `NOOP` and `QUIT`, and
//! records every delivered message ([`SmtpStub::messages`]) and every
//! connection ([`SmtpStub::connections`]). [`MailMode`] makes it refuse the
//! recipient, refuse the message body, refuse the login, or drop the
//! connection right after the greeting, or [`MailMode::Hang`]: accept the connection and never
//! answer it (VEZHA-134). The stub also counts the connections that are open at the same time
//! ([`SmtpStub::open_connections`], [`SmtpStub::peak_open_connections`]): a connection is open
//! until the client closes it or the stub ends the dialogue.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use vezha_adapter_smtp::{DisabledMailer, SmtpMailer, SmtpSettings};
use vezha_application::Mailer;

use crate::stub_net::{StubTask, accept_loop, bind_loopback};

/// How the stub answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MailMode {
    /// Accepts the message (250).
    Accept,
    /// Answers `550` to `RCPT TO` (an unknown mailbox).
    RefuseRecipient,
    /// Answers `550` to `RCPT TO` in the way a real relay does (VEZHA-239): three lines that
    /// QUOTE the address (as sent, in capitals, and without its `+tag` under another domain),
    /// the last one with an escape sequence, a bell and a bidirectional override in it.
    RefuseRecipientQuoting,
    /// Answers `554` after `DATA` (a transaction failure).
    RefuseMessage,
    /// Answers `451` to `RCPT TO` (a temporary local error: a 4xx reply, which can pass; VEZHA-116 QA).
    TryLater,
    /// Answers `535` to `AUTH`.
    RefuseLogin,
    /// Accepts the TCP connection and closes it without a greeting.
    Drop,
    /// Accepts the TCP connection and never says a word (no greeting), like a relay that
    /// stopped responding; the connection is held until the client closes it.
    Hang,
    /// Takes the whole message and answers `250` to the end of the data (the message is delivered: it is in
    /// [`SmtpStub::messages`]), then never answers the `QUIT` (VEZHA-36 O4b: today a delivered mail turns into a
    /// timeout, so a retry, at the bound).
    StallAtQuit,
    /// Takes the whole message (it is in [`SmtpStub::messages`]) and never answers the end of the data: the relay MAY
    /// have queued it and the client cannot know (VEZHA-36 O4b: a failure at the bound, as at-least-once says).
    SilentAfterData,
}

/// One delivered message, as the server received it.
#[derive(Clone, Debug)]
pub(crate) struct MailMessage {
    pub(crate) mail_from: String,
    pub(crate) rcpt_to: Vec<String>,
    /// Raw RFC 5322 text (headers, blank line, body), CRLF line ends.
    pub(crate) data: String,
}

impl MailMessage {
    /// The value of header `name` (first occurrence), unfolded.
    pub(crate) fn header(&self, name: &str) -> Option<String> {
        let head = self.data.split("\r\n\r\n").next().unwrap_or("");
        let prefix = format!("{}:", name.to_ascii_lowercase());
        let mut value: Option<String> = None;
        for line in head.split("\r\n") {
            match value.as_mut() {
                Some(v) if line.starts_with(' ') || line.starts_with('\t') => {
                    v.push(' ');
                    v.push_str(line.trim());
                }
                Some(_) => break,
                None => {
                    if line.to_ascii_lowercase().starts_with(&prefix) {
                        value = Some(line[prefix.len()..].trim().to_string());
                    }
                }
            }
        }
        value
    }

    /// The text after the header block, CRLF turned into LF.
    pub(crate) fn body(&self) -> String {
        self.data
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.replace("\r\n", "\n"))
            .unwrap_or_default()
    }
}

/// What one client connection did.
#[derive(Clone, Debug, Default)]
pub(crate) struct MailConnection {
    /// `(user, password)` of the AUTH exchange, if the client logged in.
    pub(crate) login: Option<(String, String)>,
    /// The command verbs received, in order (`EHLO`, `AUTH`, `MAIL`, ...).
    pub(crate) verbs: Vec<String>,
}

struct Inner {
    mode: Mutex<MailMode>,
    messages: Mutex<Vec<MailMessage>>,
    /// Messages whose DATA the server read and then refused (554): never delivered, kept so a test
    /// can tell what was offered (VEZHA-103: the code of a refused verification mail).
    refused: Mutex<Vec<MailMessage>>,
    connections: Mutex<Vec<MailConnection>>,
    /// Connections open right now, and the most there ever were at once.
    open: AtomicUsize,
    peak_open: AtomicUsize,
    /// Whether the EHLO reply offers `SMTPUTF8` (off by default: the stub never did, and a Unicode recipient is then a client error, as for a
    /// relay that does not take it; [`SmtpStub::start_with_smtputf8`] turns it on).
    smtputf8: bool,
}

/// Counts one open connection for as long as it lives.
struct OpenGuard(Arc<Inner>);

impl OpenGuard {
    fn new(inner: &Arc<Inner>) -> OpenGuard {
        let now = inner.open.fetch_add(1, Ordering::SeqCst) + 1;
        inner.peak_open.fetch_max(now, Ordering::SeqCst);
        OpenGuard(inner.clone())
    }
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct SmtpStub {
    inner: Arc<Inner>,
    port: u16,
    // Held for its drop: aborts the accept loop.
    _task: StubTask,
}

/// The `#[cfg(test)]` seam of the composition (see the module comment): the settings of a test build send in clear, and the adapter
/// refuses every host that is not loopback at send time (`MailStage::RelaySetup`, `0x00FF000B`: before any connection), so a
/// misconfigured test cannot send real mail. Called by `bootstrap::mail::compose_mailer` in test builds ONLY; this module is declared
/// `#[cfg(test)]` (the adapter's guard accepts the name of the switch only in test code).
pub(crate) fn loopback_for_tests(settings: SmtpSettings) -> SmtpSettings {
    settings.plaintext_loopback_for_tests()
}

/// What a test hands to the worker and to the mail facades where production hands a composed `Arc<dyn Mailer>`: the relay the stub stands
/// for (the five `SMTP_*` values), as the tests of the call sites built it before the migration (`SmtpConfig` of `app_state.rs`). It is
/// turned into the real adapter (`SmtpMailer`, no TLS, loopback only) by [`SmtpConfig::mailer`]; nothing else is faked.
#[derive(Clone)]
pub(crate) struct SmtpConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
    pub(crate) from: String,
}

impl SmtpConfig {
    /// The settings the composition root would build from these values (STARTTLS required; the test seam switches it off).
    pub(crate) fn settings(&self) -> SmtpSettings {
        loopback_for_tests(SmtpSettings::new(
            self.host.clone(),
            self.port,
            self.user.clone(),
            self.pass.clone(),
            self.from.clone(),
        ))
    }

    /// The real SMTP adapter over these settings.
    pub(crate) fn mailer(&self) -> Arc<dyn Mailer> {
        Arc::new(SmtpMailer::new(self.settings()))
    }
}

/// The mailer a test composes for an optional relay: the adapter, or the disabled one (`None`, a deployment with no `SMTP_*`).
pub(crate) fn mailer_of(config: Option<SmtpConfig>) -> Arc<dyn Mailer> {
    match config {
        Some(config) => config.mailer(),
        None => Arc::new(DisabledMailer),
    }
}

async fn line(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Option<String> {
    let mut buf = String::new();
    match read.read_line(&mut buf).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(buf.trim_end_matches(['\r', '\n']).to_string()),
    }
}

/// Reads and says nothing until the client hangs up (a relay that stopped answering).
async fn hold_until_hangup(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) {
    let mut sink = [0u8; 512];
    while matches!(tokio::io::AsyncReadExt::read(read, &mut sink).await, Ok(n) if n > 0) {}
}

fn decode_b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

async fn serve(inner: Arc<Inner>, stream: TcpStream) {
    let mode = *inner.mode.lock().unwrap();
    let _open = OpenGuard::new(&inner);
    let index = {
        let mut connections = inner.connections.lock().unwrap();
        connections.push(MailConnection::default());
        connections.len() - 1
    };
    if mode == MailMode::Drop {
        return;
    }
    if mode == MailMode::Hang {
        // never answer; end only when the client hangs up
        let (mut read, _write) = stream.into_split();
        let mut sink = [0u8; 512];
        while matches!(tokio::io::AsyncReadExt::read(&mut read, &mut sink).await, Ok(n) if n > 0) {}
        return;
    }
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    if write.write_all(b"220 stub ESMTP ready\r\n").await.is_err() {
        return;
    }
    let mut mail_from = String::new();
    let mut rcpt_to: Vec<String> = Vec::new();
    while let Some(command) = line(&mut read).await {
        let verb = command
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        inner.connections.lock().unwrap()[index]
            .verbs
            .push(verb.clone());
        let reply: String = match verb.as_str() {
            "EHLO" | "HELO" if inner.smtputf8 => {
                "250-stub\r\n250-AUTH PLAIN LOGIN\r\n250-SMTPUTF8\r\n250 8BITMIME\r\n".to_string()
            }
            "EHLO" | "HELO" => "250-stub\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n".to_string(),
            "AUTH" => {
                if mode == MailMode::RefuseLogin {
                    "535 5.7.8 authentication failed\r\n".to_string()
                } else {
                    let mut words = command.split_whitespace().skip(1);
                    let mechanism = words.next().unwrap_or("").to_ascii_uppercase();
                    let login = if mechanism == "PLAIN" {
                        let blob = match words.next() {
                            Some(blob) => blob.to_string(),
                            None => {
                                let _ = write.write_all(b"334 \r\n").await;
                                line(&mut read).await.unwrap_or_default()
                            }
                        };
                        let decoded = decode_b64(&blob);
                        let mut fields = decoded.split('\0');
                        let _authzid = fields.next();
                        let user = fields.next().unwrap_or("").to_string();
                        let pass = fields.next().unwrap_or("").to_string();
                        Some((user, pass))
                    } else if mechanism == "LOGIN" {
                        let user = match words.next() {
                            Some(blob) => decode_b64(blob),
                            None => {
                                let _ = write.write_all(b"334 VXNlcm5hbWU6\r\n").await;
                                decode_b64(&line(&mut read).await.unwrap_or_default())
                            }
                        };
                        let _ = write.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
                        let pass = decode_b64(&line(&mut read).await.unwrap_or_default());
                        Some((user, pass))
                    } else {
                        None
                    };
                    match login {
                        Some(login) => {
                            inner.connections.lock().unwrap()[index].login = Some(login);
                            "235 2.7.0 authenticated\r\n".to_string()
                        }
                        None => "504 5.5.4 unrecognized authentication type\r\n".to_string(),
                    }
                }
            }
            "MAIL" => {
                mail_from = command
                    .split_once(':')
                    .map(|(_, rest)| rest.trim().trim_matches(['<', '>']).to_string())
                    .unwrap_or_default();
                rcpt_to.clear();
                "250 ok\r\n".to_string()
            }
            "RCPT" => {
                if mode == MailMode::TryLater {
                    "451 4.3.0 temporary local problem, try later\r\n".to_string()
                } else if mode == MailMode::RefuseRecipient {
                    "550 5.1.1 no such mailbox\r\n".to_string()
                } else if mode == MailMode::RefuseRecipientQuoting {
                    let sent = command
                        .split_once(':')
                        .map(|(_, rest)| rest.trim().trim_matches(['<', '>']).to_string())
                        .unwrap_or_default();
                    let local = sent.split('@').next().unwrap_or("");
                    let untagged = local.split('+').next().unwrap_or("");
                    format!(
                        "550-5.1.1 <{sent}>: Recipient address rejected: User unknown\r\n\
                         550-5.1.1 retry {} or {sent}.\r\n\
                         550 5.1.1 alias {untagged}@alias.example \u{1b}[31mred\u{7}\u{202e}end\r\n",
                        sent.to_uppercase()
                    )
                } else {
                    rcpt_to.push(
                        command
                            .split_once(':')
                            .map(|(_, rest)| rest.trim().trim_matches(['<', '>']).to_string())
                            .unwrap_or_default(),
                    );
                    "250 ok\r\n".to_string()
                }
            }
            "DATA" => {
                if write
                    .write_all(b"354 end with <CRLF>.<CRLF>\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut data = String::new();
                while let Some(text) = line(&mut read).await {
                    if text == "." {
                        break;
                    }
                    // dot-unstuffing (RFC 5321 4.5.2)
                    data.push_str(if text.starts_with("..") {
                        &text[1..]
                    } else {
                        &text
                    });
                    data.push_str("\r\n");
                }
                if mode == MailMode::RefuseMessage {
                    inner.refused.lock().unwrap().push(MailMessage {
                        mail_from: mail_from.clone(),
                        rcpt_to: rcpt_to.clone(),
                        data: data.trim_end_matches("\r\n").to_string(),
                    });
                    "554 5.3.0 transaction failed\r\n".to_string()
                } else {
                    inner.messages.lock().unwrap().push(MailMessage {
                        mail_from: mail_from.clone(),
                        rcpt_to: rcpt_to.clone(),
                        data: data.trim_end_matches("\r\n").to_string(),
                    });
                    if mode == MailMode::SilentAfterData {
                        hold_until_hangup(&mut read).await;
                        return;
                    }
                    "250 2.0.0 queued\r\n".to_string()
                }
            }
            "RSET" | "NOOP" => "250 ok\r\n".to_string(),
            "QUIT" => {
                if mode == MailMode::StallAtQuit {
                    hold_until_hangup(&mut read).await;
                    return;
                }
                let _ = write.write_all(b"221 bye\r\n").await;
                return;
            }
            _ => "502 5.5.2 command not recognised\r\n".to_string(),
        };
        if write.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

impl SmtpStub {
    pub(crate) async fn start() -> SmtpStub {
        SmtpStub::start_with(false).await
    }

    /// A stub whose EHLO reply also offers `SMTPUTF8` (a relay that takes an internationalised address).
    pub(crate) async fn start_with_smtputf8() -> SmtpStub {
        SmtpStub::start_with(true).await
    }

    async fn start_with(smtputf8: bool) -> SmtpStub {
        let (listener, addr) = bind_loopback("SMTP").await;
        let port = addr.port();
        let inner = Arc::new(Inner {
            mode: Mutex::new(MailMode::Accept),
            messages: Mutex::new(Vec::new()),
            refused: Mutex::new(Vec::new()),
            connections: Mutex::new(Vec::new()),
            open: AtomicUsize::new(0),
            peak_open: AtomicUsize::new(0),
            smtputf8,
        });
        let accept_inner = inner.clone();
        let task = accept_loop(listener, move |stream| {
            tokio::spawn(serve(accept_inner.clone(), stream));
        });
        SmtpStub {
            inner,
            port,
            _task: task,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// `SMTP_HOST` / `SMTP_PORT` for `TestAppBuilder::config_value`.
    pub(crate) fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    pub(crate) fn set_mode(&self, mode: MailMode) {
        *self.inner.mode.lock().unwrap() = mode;
    }

    pub(crate) fn messages(&self) -> Vec<MailMessage> {
        self.inner.messages.lock().unwrap().clone()
    }

    /// The messages the server read and refused after `DATA` (`MailMode::RefuseMessage`).
    pub(crate) fn refused_messages(&self) -> Vec<MailMessage> {
        self.inner.refused.lock().unwrap().clone()
    }

    pub(crate) fn connections(&self) -> Vec<MailConnection> {
        self.inner.connections.lock().unwrap().clone()
    }

    /// Connections open right now.
    pub(crate) fn open_connections(&self) -> usize {
        self.inner.open.load(Ordering::SeqCst)
    }

    /// The most connections that were ever open at the same time.
    pub(crate) fn peak_open_connections(&self) -> usize {
        self.inner.peak_open.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (was `only_loopback_hosts_are_allowed_by_the_test_seam`, on `checked_host`) The same property through the seam as it is now: the
    /// settings of a test build send in clear and ONLY to this machine; any other host is `RelaySetup` (`0x00FF000B`) before a connection.
    #[tokio::test]
    async fn only_loopback_hosts_are_allowed_by_the_test_seam() {
        let stub = SmtpStub::start().await;
        let mail = vezha_application::Mail {
            to: "ops@vezha.test".to_string(),
            subject: "s".to_string(),
            body: "b".to_string(),
        };
        let limits = vezha_application::MailLimits {
            connect_timeout: std::time::Duration::from_secs(2),
            total_timeout: std::time::Duration::from_secs(5),
        };
        for host in ["smtp.example.com", "10.0.0.1", "127.0.0.2", "LOCALHOST"] {
            let config = SmtpConfig {
                host: host.to_string(),
                port: stub.port(),
                user: "u".to_string(),
                pass: "p".to_string(),
                from: "Vezha <v@vezha.test>".to_string(),
            };
            match config.mailer().send(&mail, limits).await {
                Err(vezha_application::MailError::Failed {
                    stage: vezha_application::MailStage::RelaySetup,
                    ..
                }) => {}
                other => panic!("{host}: RelaySetup was expected, got {other:?}"),
            }
        }
        assert!(stub.connections().is_empty(), "no connection was made");
        for host in ["127.0.0.1", "localhost"] {
            let config = SmtpConfig {
                host: host.to_string(),
                port: stub.port(),
                user: "u".to_string(),
                pass: "p".to_string(),
                from: "Vezha <v@vezha.test>".to_string(),
            };
            config.mailer().send(&mail, limits).await.expect(host);
        }
        assert_eq!(stub.messages().len(), 2);
    }

    #[test]
    fn message_helpers_read_headers_and_body() {
        let message = MailMessage {
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            data: "From: A <a@x>\r\nSubject: Hello\r\n there\r\nTo: b@y\r\n\r\nline1\r\nline2"
                .into(),
        };
        assert_eq!(message.header("subject").as_deref(), Some("Hello there"));
        assert_eq!(message.header("TO").as_deref(), Some("b@y"));
        assert_eq!(message.header("cc"), None);
        assert_eq!(message.body(), "line1\nline2");
    }
}
