//! VEZHA-36 O4b: the composition of the mail port (one reader of `SMTP_*`, one mailer per process, the `notifications` mode composing its
//! own), the facades' table and the cut of a subject. The behaviour of the two send paths against the relay is frozen in
//! `notify/mail_golden_tests.rs`; this file holds what the migration ADDED.

use std::sync::Arc;
use std::time::Duration;

use vezha_application::{Mail, MailError, MailFailureClass, MailLimits, MailStage};

use crate::bootstrap::mail::{compose_mailer, notification_mailer, smtp_settings_from_lookup};
use crate::mail_stub::{MailMode, SmtpStub};
use crate::{
    AppConfig, MAIL_FAILURE_TEXT, MAX_SUBJECT_OCTETS, mail_for, mail_stage_code, truncate_subject,
};

const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(2),
    total_timeout: Duration::from_secs(5),
};

fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key: &str| {
        pairs
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_string())
    }
}

const OIDC: &[(&str, &str)] = &[
    ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
    ("OIDC_CLIENT_ID", "vezha"),
    ("KEYCLOAK_ADMIN", "admin"),
];

fn mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: "s".to_string(),
        body: "b".to_string(),
    }
}

// ---------------------------------------------------------------------------
// ONE reader of SMTP_*, ONE rule for what the values mean
// ---------------------------------------------------------------------------

/// The user and the password of `SMTP_USER` / `SMTP_PASS` reach the relay as the environment says (the settings have no getter for a
/// secret, so it is proven through a relay), and unset they are EMPTY (today's `unwrap_or_default`).
#[tokio::test]
async fn the_smtp_user_and_password_reach_the_relay_as_the_environment_says() {
    let stub = SmtpStub::start().await;
    let port = stub.port().to_string();
    let with = [
        ("SMTP_HOST", "127.0.0.1"),
        ("SMTP_PORT", port.as_str()),
        ("SMTP_FROM", "Vezha <v@vezha.test>"),
        ("SMTP_USER", "env-user"),
        ("SMTP_PASS", "env-pass"),
    ];
    let mailer = notification_mailer(&lookup(&with));
    mailer
        .send(&mail("ops@vezha.test"), LIMITS)
        .await
        .expect("delivered");
    let without = [
        ("SMTP_HOST", "127.0.0.1"),
        ("SMTP_PORT", port.as_str()),
        ("SMTP_FROM", "Vezha <v@vezha.test>"),
    ];
    notification_mailer(&lookup(&without))
        .send(&mail("ops@vezha.test"), LIMITS)
        .await
        .expect("delivered");
    let logins: Vec<Option<(String, String)>> =
        stub.connections().into_iter().map(|c| c.login).collect();
    assert_eq!(
        logins,
        [
            Some(("env-user".to_string(), "env-pass".to_string())),
            Some((String::new(), String::new())),
        ]
    );
}

/// `SMTP_HOST=` (set, EMPTY) is no relay in BOTH readers (decision (b)): `stack.yml` passes `${VEZHA_SMTP_HOST}`, which compose makes an
/// empty string for a deployment without mail. Before: a configured relay with no name, every send failed and the worker retried it.
#[test]
fn a_blank_smtp_host_or_sender_is_a_disabled_mailer_in_both_readers() {
    for (host, from) in [
        ("", "Vezha <v@vezha.test>"),
        ("  ", "Vezha <v@vezha.test>"),
        ("mail.test", ""),
        ("mail.test", "\t"),
        ("mail.test", "\"\""),
        ("", ""),
    ] {
        let env = [("SMTP_HOST", host), ("SMTP_FROM", from)];
        let mut all = OIDC.to_vec();
        all.extend(env);
        let business = AppConfig::from_lookup(&lookup(&all)).expect("config");
        assert!(business.smtp.is_none(), "business-api: {host:?} / {from:?}");
        let mailer = compose_mailer(business.smtp);
        assert!(!mailer.is_configured(), "business-api: {host:?} / {from:?}");
        let worker = notification_mailer(&lookup(&env));
        assert!(
            !worker.is_configured(),
            "notifications: {host:?} / {from:?}"
        );
    }
    // and a real one is configured in both
    let env = [("SMTP_HOST", "mail.test"), ("SMTP_FROM", "v@vezha.test")];
    let mut all = OIDC.to_vec();
    all.extend(env);
    assert!(compose_mailer(AppConfig::from_lookup(&lookup(&all)).unwrap().smtp).is_configured());
    assert!(notification_mailer(&lookup(&env)).is_configured());
}

/// Decision (e): a QUOTED `SMTP_FROM` (Docker env files keep the quotes) works in the notification worker as it does for `send-otp`. Before,
/// the worker's own reader kept the quotes, every alert mail failed `invalid_request` and the verification mail worked (finding F4).
#[tokio::test]
async fn the_notification_worker_reads_a_quoted_sender_as_business_api_does() {
    let stub = SmtpStub::start().await;
    let port = stub.port().to_string();
    let env = [
        ("SMTP_HOST", "127.0.0.1"),
        ("SMTP_PORT", port.as_str()),
        ("SMTP_FROM", "\"Vezha <alerts@vezha.test>\""),
        ("SMTP_USER", "u"),
        ("SMTP_PASS", "p"),
    ];
    let mut all = OIDC.to_vec();
    all.extend(env);
    let business = compose_mailer(AppConfig::from_lookup(&lookup(&all)).unwrap().smtp);
    let worker = notification_mailer(&lookup(&env));
    for (who, mailer) in [("business-api", business), ("notifications", worker)] {
        mailer
            .send(&mail("ops@vezha.test"), LIMITS)
            .await
            .unwrap_or_else(|e| panic!("{who}: {e}"));
    }
    let senders: Vec<String> = stub.messages().into_iter().map(|m| m.mail_from).collect();
    assert_eq!(senders, ["alerts@vezha.test", "alerts@vezha.test"]);
    for message in stub.messages() {
        assert_eq!(
            message.header("from").as_deref(),
            Some("Vezha <alerts@vezha.test>")
        );
    }
}

/// The two processes read the SAME rule: for a spread of environments the two readers agree on whether mail is on.
#[test]
fn the_two_readers_agree_on_every_environment() {
    let hosts = [None, Some(""), Some(" "), Some("mail.test")];
    let froms = [
        None,
        Some(""),
        Some("\"\""),
        Some("v@vezha.test"),
        Some("\"v@vezha.test\""),
    ];
    for host in hosts {
        for from in froms {
            let mut env: Vec<(&str, &str)> = Vec::new();
            if let Some(h) = host {
                env.push(("SMTP_HOST", h));
            }
            if let Some(f) = from {
                env.push(("SMTP_FROM", f));
            }
            let mut all = OIDC.to_vec();
            all.extend(env.clone());
            let business = AppConfig::from_lookup(&lookup(&all)).unwrap().smtp;
            let worker = smtp_settings_from_lookup(&lookup(&env));
            assert_eq!(
                business
                    .as_ref()
                    .map(|s| (s.host().to_string(), s.sender().to_string())),
                worker
                    .as_ref()
                    .map(|s| (s.host().to_string(), s.sender().to_string())),
                "{host:?} / {from:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// where the mailer is composed (source scans over the production files)
// ---------------------------------------------------------------------------

fn production_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let text_file = name.ends_with(".rs");
            // test modules (`*_tests.rs`, `tests.rs`, `tests/`, the stubs, the harnesses) are not the production composition
            let is_test = name.ends_with("_tests.rs")
                || name == "tests.rs"
                || name == "mail_stub.rs"
                || name == "characterization.rs"
                || path.to_string_lossy().contains("/tests/")
                || path.to_string_lossy().contains("\\tests\\");
            if text_file && !is_test {
                out.push((
                    path.to_string_lossy().replace('\\', "/"),
                    std::fs::read_to_string(&path).expect("read"),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut out,
    );
    out
}

/// Where `needle` is written in the non-comment lines of the production files (test modules and stubs are not scanned; a file that also
/// holds `#[cfg(test)]` items is scanned whole: a count that is too high shows, it never hides).
fn count_in_production(needle: &str) -> Vec<(String, usize)> {
    production_sources()
        .into_iter()
        .map(|(path, text)| {
            let n = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .map(|l| l.matches(needle).count())
                .sum::<usize>();
            (path, n)
        })
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// ONE mailer per process: the adapter is constructed in `bootstrap/mail.rs` and nowhere else; the `SMTP_*` names are read there and
/// nowhere else (no second reader: the worker's was one); `business-api` composes through `compose_mailer` exactly once.
#[test]
fn the_mailer_is_composed_in_one_place_and_the_smtp_variables_are_read_in_one_place() {
    let only_mail = |found: Vec<(String, usize)>, what: &str| {
        assert_eq!(found.len(), 1, "{what}: {found:?}");
        assert!(
            found[0].0.ends_with("bootstrap/mail.rs"),
            "{what}: {found:?}"
        );
        found[0].1
    };
    assert_eq!(
        only_mail(count_in_production("SmtpMailer::new("), "SmtpMailer::new"),
        1
    );
    assert_eq!(
        only_mail(count_in_production("DisabledMailer)"), "DisabledMailer"),
        1
    );
    for name in [
        "\"SMTP_HOST\"",
        "\"SMTP_FROM\"",
        "\"SMTP_PORT\"",
        "\"SMTP_USER\"",
        "\"SMTP_PASS\"",
    ] {
        assert_eq!(only_mail(count_in_production(name), name), 1, "{name}");
    }
    assert_eq!(
        only_mail(
            count_in_production("SmtpSettings::from_values("),
            "the one reader"
        ),
        1
    );
    let compose_calls = count_in_production("compose_mailer(");
    let config_calls: usize = compose_calls
        .iter()
        .filter(|(p, _)| p.ends_with("bootstrap/config.rs"))
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(
        config_calls, 1,
        "business-api composes ONE mailer: {compose_calls:?}"
    );
    // the plain-loopback switch is test code: no production file names it
    assert!(
        count_in_production("plaintext_loopback_for_tests").is_empty(),
        "production never turns TLS off"
    );
}

/// The `notifications` mode builds no `Ports`: it composes its mailer from the environment and hands THAT to the worker. A mode that
/// forgot would run the worker with no mailer (it does not compile) or with a disabled one: the source says which.
#[test]
fn the_notifications_mode_composes_a_mailer_and_hands_it_to_the_worker() {
    let modes = include_str!("bootstrap/modes.rs");
    let notifications = modes
        .split("ServiceMode::Notifications => {")
        .nth(1)
        .expect("the Notifications arm of spawn_aux_workers")
        .split("_ => {}")
        .next()
        .unwrap();
    assert!(
        notifications
            .contains("let mailer = crate::bootstrap::mail::notification_mailer(&env_lookup);"),
        "the mode composes its mailer"
    );
    assert!(
        notifications.contains("notify::run(channels.clone(), nats, mailer, tg_token)"),
        "and the worker gets it"
    );
    let code: String = notifications
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("SMTP_") && !code.contains("SmtpConfig"),
        "no reader of SMTP_* of its own: {code}"
    );
}

/// `business_ports` puts the composed mailer into `Ports` (not the placeholder): the port a handler reads is the adapter's.
#[tokio::test]
async fn business_ports_carries_the_composed_mailer_not_the_placeholder() {
    let stub = SmtpStub::start().await;
    let port = stub.port().to_string();
    let env = [
        ("SMTP_HOST", "127.0.0.1"),
        ("SMTP_PORT", port.as_str()),
        ("SMTP_FROM", "Vezha <v@vezha.test>"),
    ];
    let mailer = notification_mailer(&lookup(&env));
    let identity = crate::build_oidc_with_clock(
        crate::OidcSettings::from_lookup(&lookup(OIDC)).expect("oidc settings"),
        Arc::new(vezha_adapter_keycloak::SystemJwksClock),
    )
    .expect("the identity adapter")
    .identity;
    let ports = crate::app_state::business_ports(crate::app_state::BusinessAdapters {
        favorites: crate::app_state::unwired_ports().favorites.clone(),
        clusters: crate::app_state::unwired_ports().clusters.clone(),
        cluster_access: crate::app_state::unwired_ports().cluster_access.clone(),
        audit_log: crate::app_state::unwired_ports().audit_log.clone(),
        audit_retention: crate::app_state::unwired_ports().audit_retention.clone(),
        mcp_store: crate::app_state::unwired_ports().mcp_store.clone(),
        personal_channels: crate::app_state::unwired_ports().personal_channels.clone(),
        mail_guard: crate::app_state::unwired_ports().mail_guard.clone(),
        server_registry: crate::app_state::unwired_ports().server_registry.clone(),
        agent_runtime: crate::app_state::unwired_ports().agent_runtime.clone(),
        platform_admin_read: crate::app_state::unwired_ports()
            .platform_admin_read
            .clone(),
        accounts: crate::app_state::unwired_ports().accounts.clone(),
        licences: crate::app_state::unwired_ports().licences.clone(),
        identity,
        cache: crate::redis_stub::disabled_cache(),
        mailer: mailer.clone(),
        bus: crate::nats_stub::disabled_bus(),
        agent_hub: crate::grpc_modes::AgentHub::new(),
    });
    assert!(ports.mailer.is_configured());
    ports
        .mailer
        .send(&mail("ops@vezha.test"), LIMITS)
        .await
        .expect("delivered through Ports::mailer");
    assert_eq!(stub.messages().len(), 1);
    // an unwired port is loud, never "mail is off"
    let unwired = crate::app_state::unwired_ports();
    assert!(unwired.mailer.is_configured());
    assert!(matches!(
        unwired.mailer.send(&mail("a@b.test"), LIMITS).await,
        Err(MailError::NotWired(_))
    ));
}

// ---------------------------------------------------------------------------
// the facade's table and the cut of a subject
// ---------------------------------------------------------------------------

/// The ONE table of failed send -> error code (`0x00FF0008..C`) and the answer `send-otp` gives: a code and the fixed text, never the cause.
#[test]
fn the_error_table_maps_every_stage_to_its_code_and_the_fixed_text() {
    for (stage, code) in [
        (MailStage::InvalidFrom, 0x00FF0008),
        (MailStage::InvalidTo, 0x00FF0009),
        (MailStage::BuildMessage, 0x00FF000A),
        (MailStage::RelaySetup, 0x00FF000B),
        (MailStage::Send, 0x00FF000C),
        (MailStage::TimedOut, 0x00FF000C),
    ] {
        assert_eq!(mail_stage_code(stage), code, "{stage:?}");
        let error = crate::mail_api_error(&MailError::Failed {
            stage,
            class: MailFailureClass::Network,
            detail: "a relay said something with a@b.test in it".to_string(),
        });
        assert_eq!(error.code, code, "{stage:?}");
        assert_eq!(error.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            error.message, MAIL_FAILURE_TEXT,
            "{stage:?}: never the cause"
        );
    }
    let not_configured = crate::mail_api_error(&MailError::NotConfigured);
    assert_eq!(
        (not_configured.code, not_configured.message.as_str()),
        (0x00060009, "SMTP not configured")
    );
    let unwired = crate::unwired_ports().mailer.clone();
    let not_wired = futures_util::FutureExt::now_or_never(unwired.send(&mail("a@b.test"), LIMITS))
        .expect("an unwired mailer answers at once")
        .expect_err("NotWired");
    let not_wired = crate::mail_api_error(&not_wired);
    assert_eq!(
        (not_wired.status, not_wired.code, not_wired.message.as_str()),
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            0x00FF000C,
            MAIL_FAILURE_TEXT
        )
    );
}

/// AUDIT-3 (F2 of the AUDIT-2 QA), through the REAL adapter and the real configuration reader: an address literal as the sender
/// (`SMTP_FROM`) or as the recipient is refused with the codes lettre 0.11.24 gave (`0x00FF0008` and `0x00FF0009`, not `0x00FF000A`),
/// and no connection is made for it.
#[tokio::test]
async fn an_address_literal_sender_or_recipient_is_refused_with_the_old_codes_and_nothing_is_sent()
{
    let stub = SmtpStub::start().await;
    let port = stub.port().to_string();
    let literals = [
        "ops@[1.2.3.4]",
        "Vezha <alerts@[IPv6:::1]>",
        "<alerts@[127.0.0.1]>",
    ];
    for literal in literals {
        // the recipient is a literal, the sender is fine
        let env = [
            ("SMTP_HOST", "127.0.0.1"),
            ("SMTP_PORT", port.as_str()),
            ("SMTP_FROM", "Vezha <v@vezha.test>"),
        ];
        let error = notification_mailer(&lookup(&env))
            .send(&mail(literal), LIMITS)
            .await
            .expect_err(literal);
        let MailError::Failed { stage, .. } = error else {
            panic!("{literal:?}: {error:?}")
        };
        assert_eq!(
            (stage, mail_stage_code(stage)),
            (MailStage::InvalidTo, 0x00FF0009),
            "recipient {literal:?}"
        );
        // the sender is a literal (SMTP_FROM), the recipient is fine
        let env = [
            ("SMTP_HOST", "127.0.0.1"),
            ("SMTP_PORT", port.as_str()),
            ("SMTP_FROM", literal),
        ];
        let error = notification_mailer(&lookup(&env))
            .send(&mail("ops@vezha.test"), LIMITS)
            .await
            .expect_err(literal);
        let MailError::Failed { stage, .. } = error else {
            panic!("{literal:?}: {error:?}")
        };
        assert_eq!(
            (stage, mail_stage_code(stage)),
            (MailStage::InvalidFrom, 0x00FF0008),
            "sender {literal:?}"
        );
    }
    assert!(stub.connections().is_empty(), "nothing was connected to");
    assert!(stub.messages().is_empty());
}

/// Decision (d): an alert subject longer than 989 octets (the group name is unbounded TEXT) is cut at a character boundary; shorter
/// ones are untouched; the cut is a prefix and valid UTF-8 for every length around the limit and for every width of character.
#[test]
fn a_subject_over_989_octets_is_cut_at_a_character_boundary() {
    assert_eq!(MAX_SUBJECT_OCTETS, 989);
    let exact = "a".repeat(989);
    assert_eq!(truncate_subject(&exact), exact);
    assert_eq!(truncate_subject(""), "");
    assert_eq!(truncate_subject("Alert: cpu"), "Alert: cpu");
    let long = format!("Alert Group: {}", "g".repeat(2987));
    assert_eq!(long.len(), 3000);
    assert_eq!(truncate_subject(&long), &long[..989]);
    for unit in ["a", "\u{439}", "\u{20ac}", "\u{1f4a5}"] {
        for extra in 0..6 {
            let subject = unit.repeat(1000 / unit.len() + extra);
            let cut = truncate_subject(&subject);
            assert!(cut.len() <= 989, "{unit:?} +{extra}: {}", cut.len());
            assert!(subject.starts_with(cut));
            assert!(
                cut.len() > 989 - unit.len(),
                "{unit:?} +{extra}: cut too much ({} octets)",
                cut.len()
            );
        }
    }
    // a 4-octet character that would straddle the limit goes whole
    let straddle = format!("{}\u{1f4a5}", "a".repeat(987));
    assert_eq!(truncate_subject(&straddle), "a".repeat(987));
    let mail = mail_for("a@b.test", &long, "body");
    assert_eq!(mail.subject.len(), 989);
    assert_eq!((mail.to.as_str(), mail.body.as_str()), ("a@b.test", "body"));
}

/// A mailer that was never wired says `NotWired` and `is_configured` true: the facade of `send-otp` answers a plain 500 with the fixed text.
#[tokio::test]
async fn send_otp_over_a_port_that_was_never_wired_is_a_plain_500() {
    let unwired = crate::unwired_ports();
    let error = crate::send_verification_email(unwired.mailer.as_ref(), "a@b.test", "s", "b")
        .await
        .expect_err("NotWired");
    assert_eq!(
        (error.status, error.code, error.message.as_str()),
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            0x00FF000C,
            MAIL_FAILURE_TEXT
        )
    );
}

/// Decision (a), the `send-otp` side: a relay that took the message and never answers the `QUIT` has delivered the verification mail: the
/// caller is told it was sent (the code is stored) and the relay saw ONE message. Before, the caller got a 500 for a mail that arrived.
#[tokio::test]
async fn a_verification_mail_whose_relay_never_answers_the_quit_is_sent() {
    let stub = SmtpStub::start().await;
    stub.set_mode(MailMode::StallAtQuit);
    let config = crate::mail_stub::SmtpConfig {
        host: stub.host().to_string(),
        port: stub.port(),
        user: "u".into(),
        pass: "p".into(),
        from: "Vezha <v@vezha.test>".into(),
    };
    let started = std::time::Instant::now();
    let result = crate::TEST_SMTP_DIALOGUE_TIMEOUT
        .scope(
            Duration::from_secs(10),
            crate::send_verification_email(
                config.mailer().as_ref(),
                "ops@vezha.test",
                "Vezha Email Verification",
                "code 123456",
            ),
        )
        .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(stub.messages().len(), 1);
    assert_eq!(stub.connections().len(), 1, "no retry");
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "the QUIT has its own short grace, not the whole dialogue bound: {:?}",
        started.elapsed()
    );
}
