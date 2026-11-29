//! VEZHA-36 O4 QA: the adapter against an INDEPENDENT relay (`tests/fixtures/qa_relay.py`: python's standard library, its own SMTP code, OpenSSL for
//! TLS, python's `email` package to read what arrived). The recording server of the adapter's own tests is written by the same team against the same
//! lettre; this one shares neither the SMTP code nor the TLS stack with the adapter. Needs `python3` (3.8+) on PATH (`QA_PYTHON` names another).
//! `#[ignore]`d like the other socket tests; `scripts/ci/adapter-smtp-tests.sh` runs it.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::{Mail, MailError, MailLimits, Mailer};

const USER: &str = "qa-user";
const PASS: &str = "qa-pass-S3cret!";
const FROM: &str = "Vezha <noreply@vezha.test>";
const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(20),
};

static DIRS: AtomicUsize = AtomicUsize::new(0);

struct Pki {
    ca_der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
}

fn pki(dns: &[&str]) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "qa o4 ca");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "qa relay");
    p.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    for name in dns {
        p.subject_alt_names.push(SanType::DnsName((*name).to_string().try_into().unwrap()));
    }
    let cert = p.signed_by(&key, &ca_cert, &ca_key).unwrap();
    Pki {
        ca_der: ca_cert.der().to_vec(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

struct Relay {
    child: Child,
    port: u16,
    out: PathBuf,
    pki: Pki,
}

impl Relay {
    fn start(mode: &str, extra: &[&str]) -> Relay {
        Relay::start_with(mode, extra, &["localhost"])
    }

    fn start_with(mode: &str, extra: &[&str], dns: &[&str]) -> Relay {
        let out = std::env::temp_dir().join(format!("qa-o4-relay-{}-{}", std::process::id(), DIRS.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&out).unwrap();
        let pki = pki(dns);
        std::fs::write(out.join("server.pem"), &pki.cert_pem).unwrap();
        std::fs::write(out.join("server.key"), &pki.key_pem).unwrap();
        let python = std::env::var("QA_PYTHON").unwrap_or_else(|_| "python3".to_string());
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qa_relay.py");
        let mut child = Command::new(&python)
            .arg("-I")
            .arg(&script)
            .arg("--cert")
            .arg(out.join("server.pem"))
            .arg("--key")
            .arg(out.join("server.key"))
            .arg("--out")
            .arg(out.join("store"))
            .arg("--mode")
            .arg(mode)
            .args(extra)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start `{python}` (this QA test needs python3 on PATH): {e}"));
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let port: u16 = line.trim().strip_prefix("PORT ").unwrap_or_else(|| panic!("the relay said {line:?}")).parse().unwrap();
        Relay { child, port, out: out.join("store"), pki }
    }

    fn settings(&self, host: &str) -> SmtpSettings {
        SmtpSettings::new(host, self.port, USER, PASS, FROM).with_extra_root_der(self.pki.ca_der.clone())
    }

    fn meta(&self, n: usize) -> HashMap<String, String> {
        let text = std::fs::read_to_string(self.out.join(format!("msg{n}.meta"))).unwrap_or_else(|e| panic!("msg{n}.meta: {e}"));
        text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn read(&self, n: usize, ext: &str) -> Vec<u8> {
        std::fs::read(self.out.join(format!("msg{n}.{ext}"))).unwrap_or_else(|e| panic!("msg{n}.{ext}: {e}"))
    }

    fn stored(&self) -> usize {
        std::fs::read_dir(&self.out).map(|d| d.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".eml")).count()).unwrap_or(0)
    }

    /// Every line the client sent on every connection (the logs are written when a connection ends: give them a moment).
    fn client_lines(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(400));
        let mut all = Vec::new();
        let mut names: Vec<_> = std::fs::read_dir(&self.out).map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
        names.sort();
        for name in names.into_iter().filter(|n| n.starts_with("conn") && n.ends_with(".log")) {
            all.extend(std::fs::read_to_string(self.out.join(name)).unwrap().lines().map(str::to_string));
        }
        all
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(parent) = self.out.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail { to: to.to_string(), subject: subject.to_string(), body: body.to_string() }
}

fn lf(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n").replace('\r', "\n")
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn the_adapter_delivers_to_an_independent_starttls_relay_and_python_reads_what_it_sent() {
    let relay = Relay::start("ok", &[]);
    let mailer = SmtpMailer::new(relay.settings("127.0.0.1"));
    let cases: Vec<(&str, String, String)> = vec![
        ("Vezha Email Verification", "Your Vezha verification code is: 123456\n\nThis code expires in 10 minutes.".to_string(), "a@example.test".into()),
        ("\u{41f}\u{440}\u{438}\u{432}\u{456}\u{442} \u{1f514}", "\u{442}\u{435}\u{441}\u{442}\n\u{1f534} line two\n".to_string(), "Pavel <p@example.test>".into()),
        ("dots", ".\n..\n...\r\n.\r\nend. \n.".to_string(), "a@example.test".into()),
        ("smuggle", "x\r\n.\r\nMAIL FROM:<evil@example.test>\r\nRCPT TO:<evil@example.test>\r\nDATA\r\nQUIT\r\n".to_string(), "a@example.test".into()),
        ("long line", "x".repeat(5000), "a@example.test".into()),
        ("200 KB", "caf\u{e9} ".repeat(30_000), "a@example.test".into()),
        ("A\r\nBcc: evil@example.test", "body".to_string(), "a@example.test".into()),
    ];
    for (i, (subject, body, to)) in cases.iter().enumerate() {
        mailer.send(&mail(to, subject, body), LIMITS).await.unwrap_or_else(|e| panic!("case {i} {subject:?}: {e:?}"));
        let n = i + 1;
        let meta = relay.meta(n);
        let headers = String::from_utf8(relay.read(n, "headers")).unwrap();
        let headers: Vec<&str> = headers.lines().collect();
        assert_eq!(headers, ["From", "To", "Subject", "Content-Type", "Content-Transfer-Encoding", "Date"], "case {i}: the header set (python's reading)");
        assert_eq!(meta["defects"], "0", "case {i}: python found a defect in the message");
        assert!(meta["tls"].starts_with("TLSv1."), "case {i}: the dialogue was not in TLS: {meta:?}");
        assert_eq!(meta["auth_user"], USER, "case {i}");
        assert_eq!(meta["auth_pass"], PASS, "case {i}");
        assert!(["PLAIN", "LOGIN"].contains(&meta["auth_mech"].as_str()), "case {i}: {}", meta["auth_mech"]);
        assert_eq!(meta["mail_from"], "noreply@vezha.test", "case {i}");
        assert_eq!(meta["rcpt"].matches('|').count(), 0, "case {i}: one recipient only: {}", meta["rcpt"]);
        let rcpt_addr = to.rsplit('<').next().unwrap().trim_end_matches('>');
        assert_eq!(meta["rcpt"], rcpt_addr, "case {i}");
        // the subject python decodes is the subject sent, except that a line break is not a header: python sees it as the encoded word's text
        let got_subject = String::from_utf8(relay.read(n, "subject")).unwrap();
        if subject.contains('\r') || subject.contains('\n') {
            assert!(!got_subject.is_empty());
        } else {
            assert_eq!(&got_subject, subject, "case {i}: the subject");
        }
        let mut want = lf(body.as_bytes());
        if !want.ends_with('\n') {
            want.push('\n'); // the DATA section always ends with a line end: the codec adds it (as today)
        }
        assert_eq!(lf(&relay.read(n, "body")), want, "case {i}: the body (line ends compared as LF)");
    }
    assert_eq!(relay.stored(), cases.len());
    // the order of the dialogue as the relay saw it: STARTTLS first, the handshake, AUTH only after it, one connection per send
    let lines = relay.client_lines();
    let tls_at = lines.iter().position(|l| l.starts_with("TLS ")).expect("a handshake was seen");
    let auth_at = lines.iter().position(|l| l.starts_with("AUTH")).expect("an AUTH was seen");
    let starttls_at = lines.iter().position(|l| l == "STARTTLS").expect("STARTTLS was seen");
    assert!(starttls_at < tls_at && tls_at < auth_at, "{lines:?}");
    assert!(!lines.iter().take(tls_at).any(|l| l.starts_with("AUTH") || l.starts_with("MAIL") || l.starts_with("RCPT") || l == "DATA"), "{lines:?}");
    assert_eq!(lines.iter().filter(|l| l.starts_with("STARTTLS")).count(), cases.len(), "one connection per send");
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn tls_version_limits_of_the_relay_are_met_by_the_adapter() {
    for (extra, want) in [(["--tls-min", "1.3"], "TLSv1.3"), (["--tls-max", "1.2"], "TLSv1.2")] {
        let relay = Relay::start("ok", &extra);
        let mailer = SmtpMailer::new(relay.settings("127.0.0.1"));
        mailer.send(&mail("a@example.test", "Your code", "123456"), LIMITS).await.unwrap_or_else(|e| panic!("{extra:?}: {e:?}"));
        assert_eq!(relay.meta(1)["tls"], want, "{extra:?}");
    }
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn the_server_name_is_sent_for_a_host_name_and_not_for_an_address() {
    let relay = Relay::start("ok", &[]);
    SmtpMailer::new(relay.settings("localhost")).send(&mail("a@example.test", "Your code", "123456"), LIMITS).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(relay.meta(1)["sni"], "localhost");
    SmtpMailer::new(relay.settings("127.0.0.1")).send(&mail("a@example.test", "Your code", "123456"), LIMITS).await.unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(relay.meta(2)["sni"], "", "an IP address is no server name (RFC 6066)");
}

async fn refused(relay: &Relay, settings: SmtpSettings) {
    let r = SmtpMailer::new(settings).send(&mail("a@example.test", "Your code", "123456"), LIMITS).await;
    assert!(matches!(r, Err(MailError::Failed { .. })), "{r:?}");
    assert_eq!(relay.stored(), 0, "a message was accepted");
    let lines = relay.client_lines();
    assert!(!lines.iter().any(|l| l.starts_with("AUTH") || l.starts_with("MAIL") || l.starts_with("RCPT") || l == "DATA"), "the client went on after the refusal: {lines:?}");
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_forged_reply_behind_the_220_of_starttls_is_refused() {
    let relay = Relay::start("inject", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_relay_that_strips_starttls_gets_neither_the_credentials_nor_the_mail() {
    let relay = Relay::start("no-starttls", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_relay_that_refuses_starttls_gets_neither_the_credentials_nor_the_mail() {
    let relay = Relay::start("refuse-starttls", &[]);
    refused(&relay, relay.settings("127.0.0.1")).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_certificate_nobody_trusts_is_refused_before_the_credentials() {
    let relay = Relay::start("ok", &[]);
    // no extra root: the bundled webpki roots do not know the test CA
    refused(&relay, SmtpSettings::new("127.0.0.1", relay.port, USER, PASS, FROM)).await;
}

#[tokio::test]
#[ignore = "needs python3; opens loopback sockets"]
async fn a_certificate_for_another_name_is_refused_before_the_credentials() {
    // the certificate names the address 127.0.0.1 only; the settings ask for the name `localhost`, which resolves to this machine and which the
    // certificate does not carry
    let relay = Relay::start_with("ok", &[], &[]);
    refused(&relay, relay.settings("localhost")).await;
}

// ---- no secret in any log line, Display or Debug, on the TLS paths (the dev's `logs.rs` runs plaintext loopback only) ----------------------------------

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
            self.lines.lock().unwrap().push(format!("SPAN {} {}", a.metadata().target(), text.0));
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut text = Text(String::new());
            event.record(&mut text);
            self.lines.lock().unwrap().push(format!("{} {} {}", event.metadata().level(), event.metadata().target(), text.0));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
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
        for settings in [relay.settings("127.0.0.1"), SmtpSettings::new("127.0.0.1", relay.port, USER, PASS, FROM), relay.settings("localhost")] {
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
    let mailer = SmtpMailer::new(SmtpSettings::new("127.0.0.1", 9, USER, PASS, "not an address"));
    shown.push(format!("{:?}", mailer.send(&victim, LIMITS).await));
    shown.push(format!("{:?}", SmtpMailer::new(SmtpSettings::new("127.0.0.1", 9, USER, PASS, FROM)).send(&mail("bad\r\nBcc: x@y.test", "s", "b"), LIMITS).await));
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
    assert!(!lines.is_empty(), "the adapter logged nothing at all: the capture is broken");
    for text in lines.iter().chain(shown.iter()) {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{secret:?} in {text:?}");
        }
    }
}
