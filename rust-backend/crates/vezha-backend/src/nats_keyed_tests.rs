//! VEZHA-210, BERSERK stage 2: the NATS message authentication at the REAL publish and receive
//! sites, with a key.
//!
//! The process-wide authentication (`nats_auth::install`) is a `OnceLock`: set once, for the whole
//! process, and every publish and receive site reads it. A test process runs hundreds of tests that
//! use those sites WITHOUT a key, so a test must not install one. A keyed test therefore runs in a
//! CHILD process: the parent test starts this very test binary again, filtered to exactly one
//! `child::` test, with `VEZHA_NATS_KEYED_CHILD=1`; the child installs the key the way production
//! does (`nats_auth::install`) and drives the real site; the parent asserts that the child ran and
//! passed. A `child::` test that runs without the variable returns at once (the normal run of the
//! whole suite): the parent is the test that counts, and it fails when the child fails.
//!
//! What the child tests prove (each fails when the behaviour it names is removed, see the planted
//! failures in `rust-backend/TESTING.md`):
//! * `execute_command_via_nats` publishes the request signed, ignores an unsigned and a wrongly
//!   signed reply on the inbox and takes the correctly signed one;
//! * `install` with a key makes `publish`, `publish_with_reply` and `open` sign and verify, once
//!   (the first installation wins); without a key it warns once and leaves messages as they are;
//! * `NATS_REQUIRE_SIGNED` without a key fails `load_nats_settings` and `build_app_state` (the
//!   startup), and installs nothing.

use crate::nats_auth::{self, ENVELOPE_MAGIC, NatsAuth, NatsCredentials, NatsSettings};
use crate::nats_auth_tests::settings as settings_from;
use crate::nats_stub::NatsStub;
use std::collections::HashMap;
use std::process::Command;

/// Set in the child process of a keyed test.
pub(crate) const CHILD_ENV: &str = "VEZHA_NATS_KEYED_CHILD";
/// 32 bytes of 0x07 as hex: the key of the keyed tests.
pub(crate) const KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

pub(crate) fn is_child() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
}

/// The start of a child test that runs with the process-wide key: `false` in the parent process
/// (the child test is then a no-op, the parent runs it through [`run_child`]); in the child it
/// installs the key and returns `true`.
pub(crate) fn child_prelude() -> bool {
    if !is_child() {
        return false;
    }
    install_key();
    true
}

/// The key as bytes.
pub(crate) fn key() -> Vec<u8> {
    vec![7u8; 32]
}

/// Another party holding the same key (a sender or a receiver on the other side of NATS).
pub(crate) fn peer() -> NatsAuth {
    NatsAuth::new(key())
}

/// Installs the process-wide key the way production does, from the environment-shaped settings.
pub(crate) fn install_key() {
    let settings = NatsSettings::from_lookup(&|name| match name {
        "NATS_MESSAGE_KEY" => Some(KEY_HEX.to_string()),
        _ => None,
    })
    .expect("settings");
    nats_auth::install(&settings).expect("install");
    assert!(nats_auth::global().is_some(), "the key is installed");
}

/// Runs the child test `test` (a full test path) of this binary in its own process, and returns what
/// it printed; panics when it failed or did not run exactly one test.
pub(crate) fn run_child(test: &str, envs: &[(&str, &str)]) -> String {
    let exe = std::env::current_exe().expect("this test binary");
    let output = Command::new(exe)
        .args([
            test,
            "--exact",
            "--include-ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD_ENV, "1")
        .envs(envs.iter().copied())
        .output()
        .expect("start the child test process");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "the keyed child test {test} failed\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    stdout
}

// ---------------------------------------------------------------------------------------------
// the parents (they run in the normal suite)
// ---------------------------------------------------------------------------------------------

#[test]
fn keyed_execute_command_signs_the_request_and_ignores_forged_replies() {
    run_child("nats_keyed_tests::child::execute_command", &[]);
}

#[test]
fn keyed_no_responders_is_a_502_at_once_before_the_signature_is_looked_at() {
    run_child("nats_keyed_tests::child::no_responders", &[]);
}

#[test]
fn keyed_ingress_hub_errors_travel_signed_and_end_as_the_transport_answers() {
    run_child("nats_keyed_tests::child::typed_transport_error", &[]);
}

#[test]
fn an_unkeyed_process_drops_the_signed_messages_of_a_keyed_peer_with_one_warn() {
    run_child("nats_keyed_tests::child::unkeyed_receiver", &[]);
}

#[test]
fn keyed_install_signs_and_verifies_process_wide_and_the_first_install_wins() {
    run_child("nats_keyed_tests::child::install_with_a_key", &[]);
}

#[test]
fn keyed_install_without_a_key_warns_once_and_leaves_messages_unsigned() {
    run_child("nats_keyed_tests::child::install_without_a_key", &[]);
}

#[test]
fn require_signed_without_a_key_stops_the_startup_end_to_end() {
    // the real environment of a process: the child reads it with `env_lookup`
    let out = run_child(
        "nats_keyed_tests::child::startup_requires_a_key",
        &[
            ("NATS_REQUIRE_SIGNED", "true"),
            ("OIDC_ISSUER_URL", "http://127.0.0.1:1/realms/x"),
            ("OIDC_CLIENT_ID", "vezha"),
            ("KEYCLOAK_ADMIN", "admin"),
        ],
    );
    assert!(
        out.contains("refusing to start without message authentication"),
        "{out}"
    );
}

// ---------------------------------------------------------------------------------------------
// the children
// ---------------------------------------------------------------------------------------------

mod child {
    use super::*;
    use crate::alert_pipeline::wait_until;
    use crate::auth_db_outage_tests::capture_warnings;
    use std::time::Duration;
    use uuid::Uuid;

    const REPLY: &str = r#"{"success":true,"output":"the real answer","error":""}"#;

    #[tokio::test]
    async fn execute_command() {
        if !child_prelude() {
            return;
        }
        let stub = NatsStub::start().await;
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        let server_id = Uuid::new_v4();
        let task = {
            let nats = nats.clone();
            tokio::spawn(async move {
                crate::execute_command_via_nats(&nats, server_id, 5, HashMap::new()).await
            })
        };
        let subject = format!("vezha.cmd.{server_id}");
        wait_until("the command request", || {
            !stub.published_on(&subject).is_empty()
        })
        .await;
        let request = stub.published_on(&subject).remove(0);
        // the request is signed, and carries the command
        assert!(
            request.payload.starts_with(ENVELOPE_MAGIC),
            "the request is an envelope"
        );
        let inbox = request.reply.clone().expect("a reply inbox");
        // the reply subject is bound by the MAC: the agent side verifies with the inbox it got
        let plain = peer()
            .verify_reply(&subject, Some(&inbox), &request.payload)
            .expect("a request the agent side can verify");
        let json: serde_json::Value = serde_json::from_slice(plain).expect("json");
        assert_eq!(json["command_type"], 5);
        assert!(
            peer()
                .verify_reply(&subject, Some("_INBOX.attacker"), &request.payload)
                .is_err(),
            "the same request with another reply subject must not verify"
        );
        assert!(peer().verify(&subject, &request.payload).is_err());

        let rejected = || nats_auth::global().expect("keyed").rejected();
        // an unsigned reply: dropped, the wait goes on
        stub.inject(
            &inbox,
            br#"{"success":true,"output":"FORGED unsigned","error":""}"#,
        );
        wait_until("the unsigned reply to be refused", || rejected() >= 1).await;
        // a reply signed with another key: dropped too
        let stranger = NatsAuth::new(vec![9u8; 32]);
        stub.inject(
            &inbox,
            &stranger.sign(
                &inbox,
                br#"{"success":true,"output":"FORGED other key","error":""}"#,
            ),
        );
        wait_until("the wrongly signed reply to be refused", || rejected() >= 2).await;
        // a correctly signed reply signed for ANOTHER subject (a replayed answer of a different
        // inbox) is dropped as well
        stub.inject(
            &inbox,
            &peer().sign("vezha.cmd.someone-else", REPLY.as_bytes()),
        );
        wait_until("the misdirected reply to be refused", || rejected() >= 3).await;
        assert!(!task.is_finished(), "no forged reply ended the wait");

        // the genuine, signed reply is the answer
        stub.inject(&inbox, &peer().sign(&inbox, REPLY.as_bytes()));
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the answer arrives")
            .expect("the task")
            .expect("a command result");
        assert!(result.0.success);
        assert_eq!(result.0.output.as_deref(), Some("the real answer"));
        assert_eq!(
            rejected(),
            3,
            "exactly the three forged replies were refused"
        );
    }

    /// VEZHA-151 fix batch: with a key, a request nobody listens to is answered by the server's own
    /// "no responders" status, which is not signed: it must end the wait at once as the 502
    /// `0x000D0011`, not be dropped by `open` (that left the wait to run its 30 s out, then a 504).
    #[tokio::test]
    async fn no_responders() {
        if !child_prelude() {
            return;
        }
        let stub = NatsStub::start().await;
        stub.answer_no_responders();
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            crate::execute_command_via_nats(&nats, Uuid::new_v4(), 5, HashMap::new()),
        )
        .await
        .expect("the answer is at once, not after the 30 s wait");
        let Err(error) = result else {
            panic!("a request nobody listens to must fail");
        };
        assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
        assert_eq!(error.code, 0x000D0011, "{}", error.message);
        assert_eq!(error.message, "Agent not connected");
        assert_eq!(
            nats_auth::global().expect("keyed").rejected(),
            0,
            "the status message was not taken for a forged reply"
        );
    }

    /// VEZHA-151 fix batch: the REAL ingress handler with the key answers a hub error with a SIGNED
    /// reply that carries `transport_error`; the business side verifies it and answers the 502.
    #[tokio::test]
    async fn typed_transport_error() {
        use futures_util::StreamExt;
        if !child_prelude() {
            return;
        }
        let stub = NatsStub::start().await;
        let business = async_nats::connect(stub.url()).await.expect("connect");
        let ingress = async_nats::connect(stub.url()).await.expect("connect");
        let server_id = Uuid::new_v4();
        let subject = format!("vezha.cmd.{server_id}");
        let mut sub = ingress.subscribe(subject.clone()).await.expect("subscribe");
        ingress.flush().await.expect("flush");
        wait_until("the ingress subscription", || {
            stub.subscriptions().contains(&subject)
        })
        .await;
        let hub = crate::grpc_modes::AgentHub::new();
        tokio::spawn(async move {
            while let Some(msg) = sub.next().await {
                crate::grpc_modes::handle_nats_command_with(
                    nats_auth::global(),
                    &hub,
                    server_id,
                    msg,
                    &ingress,
                )
                .await;
            }
        });
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            crate::execute_command_via_nats(&business, server_id, 14, HashMap::new()),
        )
        .await
        .expect("the signed reply ends the wait");
        let Err(error) = result else {
            panic!("a hub failure must not be a command result");
        };
        assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
        assert_eq!(error.code, 0x000D0012, "{}", error.message);
        assert_eq!(error.message, "Agent not connected");
        assert_eq!(nats_auth::global().expect("keyed").rejected(), 0);
    }

    /// VEZHA-210 batch 4, the keyed child technique inverted: this process has NO key (nothing is
    /// installed) and a keyed peer's signed messages arrive. The warn gate of the unkeyed
    /// receiver is process-wide, so its "once per minute" is only deterministic in a child.
    #[tokio::test]
    async fn unkeyed_receiver() {
        if !is_child() {
            return;
        }
        assert!(nats_auth::global().is_none(), "this child is unkeyed");
        let (log, _guard) = capture_warnings();
        let sender = peer();
        let wire = sender.sign("vezha.tunnel.s.to-agent.t.data", b"SECRET-TYPED-INPUT");
        for _ in 0..3 {
            assert_eq!(
                nats_auth::open("vezha.tunnel.s.to-agent.t.data", &wire),
                None
            );
        }
        let logged = log.text();
        assert_eq!(
            logged.matches("dropped a signed NATS message").count(),
            1,
            "one warn for three drops: {logged}"
        );
        assert!(logged.contains("suppressed_since_last=0"), "{logged}");
        assert!(logged.contains("NATS_MESSAGE_KEY"), "{logged}");
        assert!(!logged.contains("SECRET-TYPED-INPUT"), "{logged}");
        // plain messages are untouched
        assert_eq!(nats_auth::open("s", b"plain"), Some(&b"plain"[..]));

        // the reply site of `execute_command_via_nats`: a signed reply (an ingress that has the
        // key answering a business node that has not) is not taken for the answer
        let stub = NatsStub::start().await;
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        let server_id = Uuid::new_v4();
        let task = {
            let nats = nats.clone();
            tokio::spawn(async move {
                crate::execute_command_via_nats(&nats, server_id, 5, HashMap::new()).await
            })
        };
        let subject = format!("vezha.cmd.{server_id}");
        wait_until("the command request", || {
            !stub.published_on(&subject).is_empty()
        })
        .await;
        let request = stub.published_on(&subject).remove(0);
        assert!(
            !request.payload.starts_with(ENVELOPE_MAGIC),
            "an unkeyed sender publishes the plain command"
        );
        let inbox = request.reply.clone().expect("a reply inbox");
        stub.inject(&inbox, &sender.sign(&inbox, REPLY.as_bytes()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "a signed reply ended the wait of an unkeyed sender"
        );
        stub.inject(&inbox, REPLY.as_bytes());
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the plain answer arrives")
            .expect("the task")
            .expect("a command result");
        assert_eq!(result.0.output.as_deref(), Some("the real answer"));
    }

    #[tokio::test]
    async fn install_with_a_key() {
        if !is_child() {
            return;
        }
        assert!(nats_auth::global().is_none(), "nothing installed yet");
        install_key();
        // the first installation wins: a later one (without a key) neither replaces it nor fails
        nats_auth::install(&NatsSettings::default()).expect("a second install is not an error");
        assert!(nats_auth::global().is_some(), "the key stays");

        let stub = NatsStub::start().await;
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        // publish signs
        nats_auth::publish(&nats, "vezha.cmd.a".to_string(), b"payload".to_vec())
            .await
            .expect("publish");
        // publish_with_reply signs, and the reply subject is bound by the MAC
        nats_auth::publish_with_reply(
            &nats,
            "vezha.cmd.b".to_string(),
            "_INBOX.x".to_string(),
            b"asked".to_vec(),
        )
        .await
        .expect("publish with reply");
        nats.flush().await.expect("flush");
        wait_until("both messages", || stub.published().len() == 2).await;
        let first = stub.published_on("vezha.cmd.a").remove(0);
        assert!(first.payload.starts_with(ENVELOPE_MAGIC));
        assert_eq!(
            peer().verify("vezha.cmd.a", &first.payload),
            Ok(&b"payload"[..])
        );
        let second = stub.published_on("vezha.cmd.b").remove(0);
        assert_eq!(second.reply.as_deref(), Some("_INBOX.x"));
        assert_eq!(
            peer().verify_reply("vezha.cmd.b", Some("_INBOX.x"), &second.payload),
            Ok(&b"asked"[..])
        );
        // the subject is bound: the same bytes do not verify on another subject
        assert!(peer().verify("vezha.cmd.c", &first.payload).is_err());

        // open: a message of the peer verifies, an unsigned one and a replay do not
        let wire = peer().sign("vezha.tunnel-out.s.terminal", b"frame");
        assert_eq!(
            nats_auth::open("vezha.tunnel-out.s.terminal", &wire),
            Some(&b"frame"[..])
        );
        assert_eq!(
            nats_auth::open("vezha.tunnel-out.s.terminal", &wire),
            None,
            "the replay is refused"
        );
        assert_eq!(
            nats_auth::open("vezha.tunnel-out.s.terminal", b"frame"),
            None
        );
    }

    #[tokio::test]
    async fn install_without_a_key() {
        if !is_child() {
            return;
        }
        let (log, _guard) = capture_warnings();
        nats_auth::install(&NatsSettings::default()).expect("install");
        nats_auth::install(&NatsSettings::default()).expect("install again");
        assert!(nats_auth::global().is_none(), "no key: nothing is signed");
        let logged = log.text();
        assert_eq!(
            logged
                .matches("NATS messages are NOT authenticated")
                .count(),
            1,
            "the warn is made once per process: {logged}"
        );
        assert!(logged.contains("NATS_MESSAGE_KEY"), "{logged}");

        // unchanged behaviour: the bytes go out and come in as they are
        let stub = NatsStub::start().await;
        let nats = async_nats::connect(stub.url()).await.expect("connect");
        nats_auth::publish(&nats, "vezha.cmd.a".to_string(), b"plain".to_vec())
            .await
            .expect("publish");
        nats.flush().await.expect("flush");
        wait_until("the message", || !stub.published().is_empty()).await;
        assert_eq!(stub.published()[0].payload, b"plain".to_vec());
        assert_eq!(
            nats_auth::open("any.subject", b"plain"),
            Some(&b"plain"[..])
        );
        // a later installation with a key does not switch signing on: the first call won
        nats_auth::install(&settings_from(&[("NATS_MESSAGE_KEY", KEY_HEX)]).unwrap())
            .expect("install with a key");
        assert!(nats_auth::global().is_none(), "the first installation wins");
    }

    #[tokio::test]
    async fn startup_requires_a_key() {
        if !is_child() {
            return;
        }
        // the environment of this process says NATS_REQUIRE_SIGNED=true and no key
        let message = crate::load_nats_settings().expect_err("the startup is refused");
        let message = message.to_string();
        assert!(
            message.contains("refusing to start without message authentication"),
            "{message}"
        );
        println!("{message}");
        // the workers that start without a Result do not start either
        assert!(crate::connect_nats().await.is_none());
        // and the app state of the business API refuses before anything is built
        let hub = crate::grpc_modes::AgentHub::new();
        let err = match crate::build_app_state(std::path::PathBuf::from("."), hub).await {
            Ok(_) => panic!("the app state was built without the key"),
            Err(err) => err.to_string(),
        };
        assert!(
            err.contains("refusing to start without message authentication"),
            "{err}"
        );
        assert!(nats_auth::global().is_none(), "nothing was installed");
    }
}

// ---------------------------------------------------------------------------------------------
// plain tests of the settings, the configuration and the logs (no key is installed)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_app_config_carries_the_nats_settings_and_hides_the_secrets() {
    let lookup = |extra: &'static [(&'static str, &'static str)]| {
        move |name: &str| -> Option<String> {
            if let Some((_, value)) = extra.iter().find(|(key, _)| *key == name) {
                return Some(value.to_string());
            }
            match name {
                "OIDC_ISSUER_URL" => Some("http://127.0.0.1:1/realms/x".to_string()),
                "OIDC_CLIENT_ID" => Some("vezha".to_string()),
                "KEYCLOAK_ADMIN" => Some("admin".to_string()),
                _ => None,
            }
        }
    };
    // nothing set: no url, no key, no credentials
    let config = crate::AppConfig::from_lookup(&lookup(&[])).expect("config");
    assert_eq!(config.nats, NatsSettings::default());
    assert_eq!(config.nats_url, None);

    // everything set
    let config = crate::AppConfig::from_lookup(&lookup(&[
        ("NATS_URL", "nats://svc:s3cretpw@nats:4222"),
        ("NATS_MESSAGE_KEY", KEY_HEX),
        ("NATS_REQUIRE_SIGNED", "yes"),
        ("NATS_TOKEN", "tok-very-secret"),
        ("NATS_TLS_REQUIRED", "1"),
    ]))
    .expect("config");
    assert_eq!(config.nats.message_key, Some(key()));
    assert!(config.nats.require_signed);
    assert_eq!(
        config.nats.credentials,
        NatsCredentials::Token("tok-very-secret".to_string())
    );
    assert!(config.nats.tls_required());
    assert_eq!(
        config.nats_url.as_deref(),
        Some("nats://svc:s3cretpw@nats:4222")
    );
    assert_eq!(
        config.nats.url.as_deref(),
        Some("nats://svc:s3cretpw@nats:4222"),
        "the settings hold the URL the connection uses"
    );
    // the Debug of the settings never shows a secret, and the URL is stripped
    let shown = format!("{:?}", config.nats);
    for secret in ["s3cretpw", "tok-very-secret", KEY_HEX, "svc"] {
        assert!(!shown.contains(secret), "{secret} leaked: {shown}");
    }
    assert!(shown.contains("nats:4222"), "{shown}");
    assert!(shown.contains("<set>"), "{shown}");
    let credentials = format!(
        "{:?} {:?} {:?}",
        NatsCredentials::UserPassword {
            user: "u-secret".into(),
            password: "p-secret".into()
        },
        NatsCredentials::Token("tok-secret".into()),
        NatsCredentials::CredsFile("/run/secrets/creds-secret".into()),
    );
    for secret in ["u-secret", "p-secret", "tok-secret", "creds-secret"] {
        assert!(!credentials.contains(secret), "{credentials}");
    }
    let auth = format!("{:?}", peer());
    assert!(auth.contains("redacted") && !auth.contains("07"), "{auth}");

    // a bad setting fails the configuration, without echoing the value
    for (pairs, needle) in [
        (&[("NATS_MESSAGE_KEY", "abcd")][..], "at least 32 bytes"),
        (
            &[("NATS_MESSAGE_KEY", "not*a*key!")][..],
            "neither valid hex",
        ),
        (&[("NATS_REQUIRE_SIGNED", "true")][..], "refusing to start"),
        (&[("NATS_REQUIRE_SIGNED", "maybe")][..], "true or false"),
        (&[("NATS_USER", "u")][..], "together"),
        (
            &[("NATS_TOKEN", "t"), ("NATS_CREDS_FILE", "/x")][..],
            "only one of",
        ),
    ] {
        let leaked: &'static [(&'static str, &'static str)] =
            Box::leak(pairs.to_vec().into_boxed_slice());
        let err = match crate::AppConfig::from_lookup(&lookup(leaked)) {
            Ok(_) => panic!("{pairs:?} must fail"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains(needle), "{pairs:?}: {err}");
        for (_, value) in pairs {
            if value.len() > 4 {
                assert!(!err.contains(value), "the value is echoed: {err}");
            }
        }
    }
}

#[test]
fn install_refuses_require_signed_without_a_key_and_installs_nothing() {
    let settings = NatsSettings {
        require_signed: true,
        ..NatsSettings::default()
    };
    let err = nats_auth::install(&settings).expect_err("refused");
    assert!(err.contains("NATS_MESSAGE_KEY"), "{err}");
    assert!(err.contains("refusing to start"), "{err}");
    // and the settings reader refuses the same combination before `install` is reached
    let err = settings_from(&[("NATS_REQUIRE_SIGNED", "true")]).expect_err("refused");
    assert!(err.contains("refusing to start"), "{err}");
}

/// The bounded warn of a dropped message: ONE line for any number of drops (the interval is a
/// minute), with the reason and the subject cut to 80 characters, and never the payload or the key.
#[test]
fn the_rejection_warn_is_one_line_and_carries_neither_payload_nor_key() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let auth = peer();
    let long_subject = format!("vezha.cmd.{}", "x".repeat(200));
    let secret_payload = b"SECRET-PAYLOAD-OF-THE-COMMAND";
    for _ in 0..5 {
        assert_eq!(
            nats_auth::open_with(Some(&auth), &long_subject, secret_payload),
            None
        );
    }
    assert_eq!(auth.rejected(), 5, "every drop is counted");
    let logged = log.text();
    assert_eq!(
        logged
            .matches("failed authentication (at most one such warn a minute)")
            .count(),
        1,
        "one warn for five drops: {logged}"
    );
    assert!(logged.contains("reason=\"unsigned\""), "{logged}");
    assert!(logged.contains("suppressed_since_last=0"), "{logged}");
    assert!(
        !logged.contains("SECRET-PAYLOAD") && !logged.contains("0707"),
        "payload or key in the log: {logged}"
    );
    // the subject is cut at 80 characters: 80 chars of it are there, the 81st is not
    let cut: String = long_subject.chars().take(80).collect();
    assert!(logged.contains(&cut), "{logged}");
    assert!(!logged.contains(&long_subject), "{logged}");
    // a rejection for each reason is told by name
    let wire = auth.sign_at("s", b"x", 1, [1u8; 16]);
    let mut altered = wire.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(
        auth.verify_at("s", &altered, 1),
        Err(nats_auth::AuthError::BadSignature)
    );
    for (error, name) in [
        (nats_auth::AuthError::Unsigned, "unsigned"),
        (nats_auth::AuthError::BadSignature, "bad signature"),
        (nats_auth::AuthError::Stale, "stale"),
        (nats_auth::AuthError::Replayed, "replayed"),
    ] {
        assert_eq!(error.as_str(), name);
    }
}

/// `connect_nats_at` and the connect options, against the stub (which accepts any credentials):
/// the credentials of each form are used to connect; an unusable creds file or a missing URL
/// disables the relay without echoing a secret; the URL is logged without its user info.
#[tokio::test]
async fn the_connection_takes_each_credential_form_and_logs_no_secret() {
    let stub = NatsStub::start().await;
    let url = stub.url();
    let with = |credentials: NatsCredentials| NatsSettings {
        url: Some(url.clone()),
        credentials,
        ..NatsSettings::default()
    };
    // no URL: no connection
    assert!(
        crate::connect_nats_at(&NatsSettings::default())
            .await
            .is_none()
    );
    for credentials in [
        NatsCredentials::None,
        NatsCredentials::UserPassword {
            user: "svc".into(),
            password: "pw".into(),
        },
        NatsCredentials::Token("tok".into()),
    ] {
        let client = crate::connect_nats_at(&with(credentials.clone())).await;
        assert!(client.is_some(), "{credentials:?}");
    }
    // the options of every form build, TLS flags included
    let tls = NatsSettings {
        tls_ca_file: Some("/nonexistent/ca.pem".into()),
        tls_required_flag: true,
        ..with(NatsCredentials::Token("tok".into()))
    };
    assert!(tls.tls_required());
    assert!(tls.connect_options().await.is_ok());
    assert!(
        NatsSettings {
            url: Some("TLS://nats:4222".into()),
            ..NatsSettings::default()
        }
        .tls_required(),
        "a tls:// scheme requires TLS, in any case"
    );
    assert!(
        !NatsSettings {
            url: Some("nats://nats:4222,nats://other:4222".into()),
            ..NatsSettings::default()
        }
        .tls_required()
    );
    assert!(
        NatsSettings {
            url: Some("nats://nats:4222, tls://other:4222".into()),
            ..NatsSettings::default()
        }
        .tls_required(),
        "one tls:// entry of a list is enough"
    );

    // an unusable creds file: the relay is disabled, the error names the file, never a secret
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let settings = NatsSettings {
        url: Some(format!(
            "nats://svc:urlpassword@{}",
            &url["nats://".len()..]
        )),
        credentials: NatsCredentials::CredsFile("/nonexistent/creds-file".into()),
        ..NatsSettings::default()
    };
    let err = settings.connect_options().await.expect_err("no such file");
    assert!(err.contains("/nonexistent/creds-file"), "{err}");
    assert!(crate::connect_nats_at(&settings).await.is_none());
    let logged = log.text();
    assert!(
        logged.contains("NATS credentials or TLS settings are unusable"),
        "{logged}"
    );
    assert!(!logged.contains("urlpassword"), "{logged}");
    assert!(!logged.contains("svc:"), "{logged}");
}

/// VEZHA-210 batch 4: the connect-failure warn names the error KIND, never the error value. The
/// value (`Debug` and `Display` alike) carries a source the code does not control; this one quotes
/// a credentialed URL the way an I/O, DNS or parse error could.
#[test]
fn a_connect_failure_warn_never_carries_the_error_value_or_the_url_password() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let leaking = async_nats::ConnectError::with_source(
        async_nats::ConnectErrorKind::Io,
        std::io::Error::other("cannot reach nats://svc:p4ss-LEAK@nats:4222 (bad auth)"),
    );
    // the hazard is real: the error's own Debug and Display hold the secret
    assert!(format!("{leaking:?}").contains("p4ss-LEAK"));
    assert!(leaking.to_string().contains("p4ss-LEAK"));
    crate::warn_nats_connect_failed("nats://nats:4222", 3, &leaking);
    let logged = log.text();
    assert!(logged.contains("NATS connect failed; retrying"), "{logged}");
    assert!(logged.contains("IO error"), "the kind is named: {logged}");
    assert!(logged.contains("nats://nats:4222"), "{logged}");
    assert!(
        !logged.contains("p4ss-LEAK"),
        "the password leaked: {logged}"
    );
    assert!(!logged.contains("svc:"), "{logged}");
}

/// A real failed connect with a credentialed URL (nothing listens on the port): every retry and the
/// final line are logged without the password or the user.
#[tokio::test]
async fn a_failed_connect_with_a_credentialed_url_logs_no_password() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let settings = NatsSettings {
        url: Some("nats://svc-user:p4ss-LEAK@127.0.0.1:1".to_string()),
        credentials: NatsCredentials::UserPassword {
            user: "u-LEAK".into(),
            password: "pw-LEAK".into(),
        },
        ..NatsSettings::default()
    };
    assert!(
        crate::connect_nats_with_backoff(&settings, &[0, 0])
            .await
            .is_none()
    );
    let logged = log.text();
    assert_eq!(
        logged.matches("NATS connect failed; retrying").count(),
        2,
        "{logged}"
    );
    assert!(
        logged.contains("NATS connect exhausted retries"),
        "{logged}"
    );
    for secret in ["p4ss-LEAK", "svc-user", "u-LEAK", "pw-LEAK"] {
        assert!(!logged.contains(secret), "{secret} leaked: {logged}");
    }
}
