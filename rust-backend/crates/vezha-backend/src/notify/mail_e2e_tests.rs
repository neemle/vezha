//! VEZHA-36 O4b: the two mail paths END TO END over a REAL STARTTLS dialogue, through `Ports` into the SMTP adapter. Not the plain-loopback
//! stub of the characterisation tests (that is the test seam of the composition: no TLS): the production settings (`SmtpSettings::new`,
//! STARTTLS required, the certificate checked against a root the test adds) and the real `SmtpMailer`, behind the `Ports` the way
//! `business_ports` builds them, called by the very facades the handlers call (`send_verification_email`, the worker through `run_with_deps`).
//!
//! TWO relays, both started per test on a loopback port:
//!  * the adapter's SCRIPTED relay (`vezha-adapter-smtp/tests/support/{server,pki}.rs`, included here by path: a rustls server with a throw-away CA
//!    that records the dialogue and can misbehave at any step);
//!  * the QA's INDEPENDENT relay (`vezha-adapter-smtp/tests/fixtures/qa_relay.py`: python standard library, TLS by OpenSSL, its own SMTP code),
//!    which needs `python3` on PATH.
//!
//! Every test is `#[ignore]`d (sockets, and python for the second relay) and runs in `scripts/ci/adapter-smtp-tests.sh`, which counts them.

#![allow(dead_code)] // the included relay offers more than these tests use

#[path = "../../../vezha-adapter-smtp/tests/support/pki.rs"]
mod pki;
#[path = "../../../vezha-adapter-smtp/tests/support/server.rs"]
mod server;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use uuid::Uuid;
use vezha_adapter_smtp::{SmtpMailer, SmtpSettings};
use vezha_application::Ports;

use super::retry::{RetryPolicy, Sleeper};
use super::*;
use crate::alert_pipeline::wait_until;
use crate::nats_stub::NatsStub;
use server::{Act, Script, Server};

const USER: &str = "e2e-user";
const PASS: &str = "e2e-pass-S3cret!";
const FROM: &str = "Vezha <alerts@vezha.test>";
const BASELINE: &str = "vezha.notification.request";
const IGNORED: &str = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh";

/// The `Ports` of a process whose mailer is the SMTP adapter over `settings`, built the way `business_ports` builds them.
fn ports_over(settings: SmtpSettings) -> Arc<Ports> {
    let identity = crate::build_oidc_with_clock(
        crate::OidcSettings::from_lookup(&|key: &str| match key {
            "OIDC_ISSUER_URL" => Some("http://idp.test/realms/vz/".to_string()),
            "OIDC_CLIENT_ID" => Some("vezha".to_string()),
            "KEYCLOAK_ADMIN" => Some("admin".to_string()),
            _ => None,
        })
        .expect("oidc settings"),
        Arc::new(vezha_adapter_keycloak::SystemJwksClock),
    )
    .expect("the identity adapter")
    .identity;
    crate::app_state::business_ports(crate::app_state::BusinessAdapters {
        favorites: crate::app_state::unwired_ports().favorites.clone(),
        clusters: crate::app_state::unwired_ports().clusters.clone(),
        cluster_access: crate::app_state::unwired_ports().cluster_access.clone(),
        identity,
        cache: crate::redis_stub::disabled_cache(),
        mailer: Arc::new(SmtpMailer::new(settings)),
        bus: crate::nats_stub::disabled_bus(),
    })
}

fn tls_relay_settings(server: &Server, ca: &pki::Ca) -> SmtpSettings {
    SmtpSettings::new("127.0.0.1", server.port(), USER, PASS, FROM).with_extra_root_der(ca.der())
}

async fn tls_server(tune: impl FnOnce(&mut Script)) -> (Server, pki::Ca) {
    let ca = pki::Ca::new("backend e2e test CA");
    let config = ca.server_config(Some("127.0.0.1".parse().unwrap()), None);
    let mut script = Script::starttls(config);
    tune(&mut script);
    (Server::start(script).await, ca)
}

fn assert_starttls_dialogue(server: &Server, connections: usize) {
    let conns = server.connections();
    assert_eq!(conns.len(), connections);
    for conn in &conns {
        assert_eq!(
            conn.verbs(),
            [
                "EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"
            ],
            "the order of a submission server"
        );
        assert!(
            !conn.auth_in_clear(),
            "the credentials never cross in clear"
        );
        assert!(!conn.mail_in_clear(), "the mail never crosses in clear");
        assert_eq!(conn.auth, Some((USER.to_string(), PASS.to_string())));
    }
}

fn data_text(received: &server::Received) -> String {
    String::from_utf8_lossy(&received.data).replace("\r\n", "\n")
}

/// `send-otp`'s mail through `Ports::mailer` and the verification facade: the dialogue is a real STARTTLS one and the message is what the
/// handler builds (`Vezha Email Verification`, the code in the body, no `Message-ID`).
#[tokio::test]
#[ignore = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_the_verification_mail_goes_through_ports_over_starttls() {
    let (server, ca) = tls_server(|_| {}).await;
    let ports = ports_over(tls_relay_settings(&server, &ca));
    assert!(ports.mailer.is_configured());
    crate::send_verification_email(
        ports.mailer.as_ref(),
        "ops@vezha.test",
        "Vezha Email Verification",
        "Your Vezha verification code is: 481516\n\nThis code expires in 10 minutes.",
    )
    .await
    .expect("delivered");
    assert_starttls_dialogue(&server, 1);
    let received = server.received();
    assert_eq!(received.len(), 1);
    assert!(received[0].tls, "the message arrived inside TLS");
    // (the server records the command lines: `MAIL FROM:<..>` and `RCPT TO:<..>`)
    assert!(
        received[0].mail_from.contains("<alerts@vezha.test>"),
        "{:?}",
        received[0].mail_from
    );
    assert_eq!(received[0].rcpts.len(), 1);
    assert!(
        received[0].rcpts[0].contains("<ops@vezha.test>"),
        "{:?}",
        received[0].rcpts
    );
    let text = data_text(&received[0]);
    assert!(
        text.contains("\nSubject: Vezha Email Verification\n"),
        "{text}"
    );
    assert!(text.contains("\nTo: ops@vezha.test\n"), "{text}");
    assert!(text.contains("verification code is: 481516\n"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("message-id:"), "{text}");
}

/// One ALERT mail through the worker (`run_with_deps`, NATS request in, the adapter out) over real STARTTLS: delivered once, counted, the
/// subject and the body as the evaluator wrote them.
#[tokio::test]
#[ignore = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_an_alert_mail_goes_through_the_worker_over_starttls() {
    let (server, ca) = tls_server(|_| {}).await;
    let ports = ports_over(tls_relay_settings(&server, &ca));
    let nats = NatsStub::start().await;
    let client = async_nats::connect(nats.url()).await.expect("NATS stub");
    let stats = Arc::new(DeliveryStats::default());
    let task = tokio::spawn(run_with_deps(
        DeliveryLimits {
            http_connect: Duration::from_secs(2),
            http_total: Duration::from_secs(2),
            smtp_connect: Duration::from_secs(5),
            delivery: Duration::from_secs(10),
            max_in_flight: 4,
            retry: RetryPolicy::NONE,
        },
        stats.clone(),
        Sleeper::tokio(),
        None,
        crate::nats_stub::bus_of(&client),
        ports.mailer.clone(),
        None,
    ));
    wait_until("the worker to subscribe", || {
        nats.subscriptions().iter().any(|s| s == BASELINE)
    })
    .await;
    nats.inject(
        BASELINE,
        serde_json::json!({
            "user_id": Uuid::new_v4(),
            "channel_type": "Email",
            "config_json": r#"{"email":"ops@vezha.test"}"#,
            "subject": "Alert: cpu.total Critical threshold",
            "body": "Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1",
        })
        .to_string()
        .as_bytes(),
    );
    wait_until("the delivery", || {
        stats.delivered.load(Ordering::Relaxed) + stats.failed.load(Ordering::Relaxed) == 1
    })
    .await;
    task.abort();
    assert_eq!(stats.delivered.load(Ordering::Relaxed), 1);
    assert_starttls_dialogue(&server, 1);
    let received = server.received();
    let text = data_text(&received[0]);
    assert!(
        text.contains("\nSubject: Alert: cpu.total Critical threshold\n"),
        "{text}"
    );
    assert!(
        text.ends_with("Server web-01: cpu.total avg=97.25, threshold=95\nIncident ID: 1\n"),
        "{text}"
    );
}

/// Decision (a) over real TLS: the relay takes the message and never answers the `QUIT` (inside TLS): ONE message, a success for the
/// verification mail and for the alert attempt, no retry.
#[tokio::test]
#[ignore = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_a_relay_that_never_answers_the_quit_has_delivered_the_mail() {
    let (server, ca) = tls_server(|script| script.quit = Act::Stall).await;
    let ports = ports_over(tls_relay_settings(&server, &ca));
    crate::send_verification_email(ports.mailer.as_ref(), "ops@vezha.test", "s", "b")
        .await
        .expect("the verification mail is delivered");
    dispatch_email_within(
        ports.mailer.as_ref(),
        "ops@vezha.test",
        Uuid::nil(),
        "Alert: x",
        "b",
        vezha_application::MailLimits {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(10),
        },
    )
    .await
    .unwrap_or_else(|e| panic!("the alert attempt is a success: {:?}", e.failure));
    assert_eq!(
        server.received().len(),
        2,
        "one message per send, none repeated"
    );
}

/// A relay with a certificate the client does not trust (no extra root): both facades FAIL before the credentials or the mail are sent; the
/// answer of `send-otp` is the fixed 500, and the worker's class is the one the adapter reports today for a handshake failure
/// (`network`, a finding F1 the owner decides: if it becomes `smtp_setup` this assertion is the one to turn).
#[tokio::test]
#[ignore = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_an_untrusted_certificate_fails_both_paths_before_any_credential() {
    let (server, _ca) = tls_server(|_| {}).await;
    let ports = ports_over(SmtpSettings::new(
        "127.0.0.1",
        server.port(),
        USER,
        PASS,
        FROM,
    ));
    let refused = crate::send_verification_email(ports.mailer.as_ref(), "ops@vezha.test", "s", "b")
        .await
        .expect_err("an untrusted certificate is refused");
    assert_eq!(
        (refused.code, refused.message.as_str()),
        (0x00FF000C, crate::MAIL_FAILURE_TEXT)
    );
    let failed = dispatch_email_within(
        ports.mailer.as_ref(),
        "ops@vezha.test",
        Uuid::nil(),
        "s",
        "b",
        vezha_application::MailLimits {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(10),
        },
    )
    .await
    .expect_err("an untrusted certificate is refused");
    assert_eq!(failed.failure.class, retry::FailureClass::Network);
    for conn in server.connections() {
        assert!(!conn.auth_in_clear() && !conn.mail_in_clear());
        assert!(conn.auth.is_none(), "no credential was sent");
    }
    assert!(server.received().is_empty());
}

/// A refusal inside TLS keeps its class through the whole stack: a 550 at `RCPT` is a permanent failure (`smtp_permanent`: not retried) and
/// the caller of `send-otp` sees the code and the fixed text.
#[tokio::test]
#[ignore = "opens loopback sockets: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_a_refusal_over_tls_is_a_permanent_failure_for_the_worker_and_a_fixed_500_for_send_otp()
 {
    let (server, ca) =
        tls_server(|script| script.rcpt = Act::reply("550 5.1.1 no such mailbox")).await;
    let ports = ports_over(tls_relay_settings(&server, &ca));
    let refused = crate::send_verification_email(ports.mailer.as_ref(), "ops@vezha.test", "s", "b")
        .await
        .expect_err("refused");
    assert_eq!(
        (refused.code, refused.message.as_str()),
        (0x00FF000C, crate::MAIL_FAILURE_TEXT)
    );
    let failed = dispatch_email_within(
        ports.mailer.as_ref(),
        "ops@vezha.test",
        Uuid::nil(),
        "s",
        "b",
        vezha_application::MailLimits {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(10),
        },
    )
    .await
    .expect_err("refused");
    assert_eq!(failed.failure.class, retry::FailureClass::SmtpPermanent);
    assert!(!failed.failure.class.is_transient());
}

// ---------------------------------------------------------------------------
// the QA's independent relay (python, OpenSSL)
// ---------------------------------------------------------------------------

struct PythonRelay {
    child: std::process::Child,
    port: u16,
    store: std::path::PathBuf,
    ca_der: Vec<u8>,
}

impl PythonRelay {
    fn start() -> PythonRelay {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        // a throw-away CA and a server certificate for `localhost` and 127.0.0.1 (the python relay reads PEM files)
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "backend e2e python CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "python relay");
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        params.subject_alt_names.push(SanType::DnsName(
            "localhost".to_string().try_into().unwrap(),
        ));
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "vezha-o4b-relay-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("server.key"), key.serialize_pem()).unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vezha-adapter-smtp/tests/fixtures/qa_relay.py");
        let mut child =
            Command::new(std::env::var("QA_PYTHON").unwrap_or_else(|_| "python3".to_string()))
                .arg("-I")
                .arg(&script)
                .arg("--cert")
                .arg(dir.join("server.pem"))
                .arg("--key")
                .arg(dir.join("server.key"))
                .arg("--out")
                .arg(dir.join("store"))
                .arg("--mode")
                .arg("ok")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| panic!("this test needs python3 on PATH: {e}"));
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port = line
            .trim()
            .strip_prefix("PORT ")
            .unwrap_or_else(|| panic!("the relay said {line:?}"))
            .parse()
            .unwrap();
        PythonRelay {
            child,
            port,
            store: dir.join("store"),
            ca_der: ca_cert.der().to_vec(),
        }
    }

    fn meta(&self, n: usize) -> std::collections::HashMap<String, String> {
        std::fs::read_to_string(self.store.join(format!("msg{n}.meta")))
            .unwrap_or_else(|e| panic!("msg{n}.meta: {e}"))
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
}

impl Drop for PythonRelay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(parent) = self.store.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

/// The same two paths against the INDEPENDENT relay (OpenSSL, its own SMTP code, `AUTH` only after the TLS upgrade, `530` before it): the
/// verification mail and one alert mail through `Ports::mailer`; the relay's own parser reads what was stored.
#[tokio::test]
#[ignore = "opens loopback sockets and needs python3: scripts/ci/adapter-smtp-tests.sh"]
async fn mail_e2e_both_paths_against_the_independent_python_relay() {
    let relay = PythonRelay::start();
    let settings = SmtpSettings::new("localhost", relay.port, USER, PASS, FROM)
        .with_extra_root_der(relay.ca_der.clone());
    let ports = ports_over(settings);
    crate::send_verification_email(
        ports.mailer.as_ref(),
        "ops@vezha.test",
        "Vezha Email Verification",
        "Your Vezha verification code is: 481516",
    )
    .await
    .expect("the verification mail");
    dispatch_email_within(
        ports.mailer.as_ref(),
        "Ops <ops@vezha.test>",
        Uuid::nil(),
        "Alert Group: \u{421}\u{435}\u{440}\u{432}\u{435}\u{440}\u{438}",
        "Server web-01: cpu avg=97\nIncident ID: 1",
        vezha_application::MailLimits {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(15),
        },
    )
    .await
    .unwrap_or_else(|e| panic!("the alert mail: {:?}", e.failure));
    let first = relay.meta(1);
    let second = relay.meta(2);
    for meta in [&first, &second] {
        assert!(
            meta.get("tls").is_some_and(|t| t.starts_with("TLS")),
            "{meta:?}"
        );
        assert_eq!(
            meta.get("auth_user").map(String::as_str),
            Some(USER),
            "{meta:?}"
        );
        assert_eq!(
            meta.get("auth_pass").map(String::as_str),
            Some(PASS),
            "{meta:?}"
        );
    }
    let subject_1 = std::fs::read_to_string(relay.store.join("msg1.subject")).unwrap();
    let subject_2 = std::fs::read_to_string(relay.store.join("msg2.subject")).unwrap();
    assert_eq!(subject_1.trim(), "Vezha Email Verification");
    assert_eq!(
        subject_2.trim(),
        "Alert Group: \u{421}\u{435}\u{440}\u{432}\u{435}\u{440}\u{438}"
    );
}
