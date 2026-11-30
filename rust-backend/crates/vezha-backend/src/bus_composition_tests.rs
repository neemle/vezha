//! VEZHA-36 O1b: the composition of the event bus port (`bootstrap/bus.rs`), the F1 pin, the disabled bus and the census of the modes.
//!
//! * `compose_bus` for no URL, for credentials the client cannot use (the creds file of the VEZHA-210 tests, which moved here from
//!   `nats_keyed_tests` / `nats_auth_tests` together with the adapter's `tests/secrets_o1b.rs`), for an address it cannot parse and for
//!   each credential form against a server: the bus is disabled (`is_configured()` false) exactly when there is no NATS to talk to, and
//!   what is logged names no secret;
//! * **F1 of the O1a QA**: the bus of the process is built with the process-wide sealer, never with `NatsEventBus::new` (which has no
//!   unkeyed-node rule): a bus made by `compose_bus` drops a keyed peer's envelope in an UNKEYED process, and the production source
//!   builds a `NatsEventBus` in ONE place, with `AuthSealer::process_wide()`;
//! * the census of the modes (`bootstrap/bus.rs`, the table at its top): which composition builds a bus, and that no production file names
//!   the `async_nats` client any more;
//! * the disabled bus against each of today's `None` behaviours (A8 of the O1a QA): `announce_rules_changed` skips, the relay answers 502
//!   "Agent not connected", the ingress node's listener logs "NATS relay disabled" and subscribes to nothing.

use std::time::Duration;

use uuid::Uuid;

use crate::bootstrap::bus::{compose_bus, compose_bus_with};
use crate::nats_auth::{NatsCredentials, NatsSettings};
use crate::nats_stub::NatsStub;
use vezha_adapter_nats::ConnectPolicy;
use vezha_application::{BusError, Subject};

fn settings_for(url: &str, credentials: NatsCredentials) -> NatsSettings {
    NatsSettings {
        url: Some(url.to_string()),
        credentials,
        ..NatsSettings::default()
    }
}

#[tokio::test]
async fn no_url_is_the_disabled_bus_and_every_call_says_not_configured() {
    let composed = compose_bus(&NatsSettings::default()).await;
    assert!(!composed.bus.is_configured());
    assert!(composed.nats.is_none(), "no adapter: no counters to export");
    let subject = Subject::new("vezha.telemetry.accepted").unwrap();
    assert_eq!(
        composed.bus.publish(&subject, bytes::Bytes::new()).await,
        Err(BusError::NotConfigured)
    );
    assert_eq!(
        composed
            .bus
            .request(&subject, bytes::Bytes::new(), Duration::from_secs(1))
            .await,
        Err(BusError::NotConfigured)
    );
    assert!(matches!(
        composed
            .bus
            .subscribe(&vezha_application::SubjectPattern::exact(&subject))
            .await,
        Err(BusError::NotConfigured)
    ));
    // the holders' view: `None`, as the old `Option<async_nats::Client>` was
    assert!(crate::configured(&composed.bus).is_none());
}

#[tokio::test]
async fn every_credential_form_connects_and_the_tls_flags_are_the_settings() {
    let stub = NatsStub::start().await;
    let url = stub.url();
    for credentials in [
        NatsCredentials::None,
        NatsCredentials::UserPassword {
            user: "svc".into(),
            password: "pw".into(),
        },
        NatsCredentials::Token("tok".into()),
    ] {
        let composed = compose_bus(&settings_for(&url, credentials.clone())).await;
        assert!(composed.bus.is_configured(), "{credentials:?}");
        assert!(
            composed.nats.as_ref().is_some_and(|bus| bus.is_connected()),
            "{credentials:?}: connected when the composition returns"
        );
    }
    // the TLS rule (the settings' own: the flag, or a tls:// scheme in any case or position)
    let tls = NatsSettings {
        tls_ca_file: Some("/nonexistent/ca.pem".into()),
        tls_required_flag: true,
        ..settings_for(&url, NatsCredentials::Token("tok".into()))
    };
    assert!(tls.tls_required());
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
}

/// An unusable creds file disables the relay without echoing a secret (the VEZHA-210 test, moved from `nats_keyed_tests`).
#[tokio::test]
async fn an_unusable_creds_file_disables_the_bus_and_the_log_names_the_file_and_no_secret() {
    let stub = NatsStub::start().await;
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let settings = NatsSettings {
        url: Some(format!(
            "nats://svc:urlpassword@{}",
            &stub.url()["nats://".len()..]
        )),
        credentials: NatsCredentials::CredsFile("/nonexistent/creds-file".into()),
        ..NatsSettings::default()
    };
    let composed = compose_bus(&settings).await;
    assert!(!composed.bus.is_configured(), "unusable settings: no NATS");
    let logged = log.text();
    assert!(
        logged.contains("NATS credentials or TLS settings are unusable"),
        "{logged}"
    );
    assert!(logged.contains("/nonexistent/creds-file"), "{logged}");
    assert!(!logged.contains("urlpassword"), "{logged}");
    assert!(!logged.contains("svc:"), "{logged}");
}

#[tokio::test]
async fn an_address_the_client_cannot_parse_disables_the_bus_and_the_log_names_no_value() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let composed = compose_bus(&settings_for(
        "nats://svc-user:p4ss-LEAK@host:notaport",
        NatsCredentials::UserPassword {
            user: "u-LEAK".into(),
            password: "pw-LEAK".into(),
        },
    ))
    .await;
    assert!(!composed.bus.is_configured());
    let logged = log.text();
    assert!(logged.contains("the NATS address is unusable"), "{logged}");
    // (the URL without its user info is shown: the bad port is in it, and it is not a secret)
    for secret in ["p4ss-LEAK", "svc-user", "u-LEAK", "pw-LEAK"] {
        assert!(!logged.contains(secret), "{secret} leaked: {logged}");
    }
}

/// A real failed connect with a credentialed URL (nothing listens on the port): every background attempt and the start-up line are
/// logged without the password or the user (the VEZHA-210 test, moved; the adapter's own is `tests/secrets_o1b.rs`).
#[tokio::test]
async fn a_failed_connect_with_a_credentialed_url_logs_no_password_through_the_composition() {
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let composed = compose_bus_with(
        &settings_for(
            "nats://svc-user:p4ss-LEAK@127.0.0.1:1",
            NatsCredentials::UserPassword {
                user: "u-LEAK".into(),
                password: "pw-LEAK".into(),
            },
        ),
        ConnectPolicy::default(),
    )
    .await;
    assert!(
        composed.bus.is_configured(),
        "a server that is down is not 'no NATS'"
    );
    // let a few background attempts run (the capture is at WARN: the lines of the adapter and of the client that a default `info`
    // filter admits; the DEBUG line of the client's connector that shows the URL is the finding of `vezha-adapter-nats/tests/secrets_o1b.rs`)
    tokio::time::sleep(Duration::from_millis(900)).await;
    let logged = log.text();
    assert!(
        logged.contains("NATS is not reachable yet"),
        "the start-up says so: {logged}"
    );
    for secret in ["p4ss-LEAK", "svc-user", "u-LEAK", "pw-LEAK"] {
        assert!(!logged.contains(secret), "{secret} leaked: {logged}");
    }
}

/// Two copies of the function that keeps a password out of a log (the backend's `nats_auth` one, for the settings' `Debug`, and the
/// adapter's, for the lines the adapter logs; the backend's module is layer `adapters` and cannot name the adapter crate): the same
/// vectors, the tables of `nats_auth_tests` and `nats_qa_tests` together, through both.
#[test]
fn the_two_strip_userinfo_functions_agree_on_every_vector_of_the_qa_table() {
    for (raw, shown) in [
        ("nats://user:pass@host:4222", "nats://host:4222"),
        ("tls://tok@host:4222/x?y=1", "tls://host:4222/x?y=1"),
        ("nats://host:4222", "nats://host:4222"),
        ("user:pw@host:4222", "host:4222"),
        (
            "nats://a:b@h1:4222, nats://c@h2:4222",
            "nats://h1:4222,nats://h2:4222",
        ),
        ("nats://host:4222/p@q", "nats://q"),
        ("nats://svc:pa/ss@host:4222", "nats://host:4222"),
        ("nats://svc:pa?ss#x@host:4222", "nats://host:4222"),
        ("nats://svc:p@ss@host:4222", "nats://host:4222"),
        ("nats://svc:@@@@@host:4222", "nats://host:4222"),
        (
            "tls://svc:a@b@c@h1:4222,nats://u:p@h2:4222",
            "tls://h1:4222,nats://h2:4222",
        ),
        ("nats://svc:a+b/c=d@host:4222", "nats://host:4222"),
        (
            "nats://svc:a/b@host:4222,nats://u:p?q@h2:4222",
            "nats://host:4222,nats://h2:4222",
        ),
        ("", ""),
    ] {
        assert_eq!(
            crate::nats_auth::strip_userinfo(raw),
            shown,
            "backend: {raw}"
        );
        assert_eq!(
            vezha_adapter_nats::strip_userinfo(raw),
            shown,
            "adapter: {raw}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// F1: the bus of the process has the unkeyed-node rule
// ---------------------------------------------------------------------------------------------

/// **F1 of the O1a QA** (`## VEZHA-36 O1a QA and TL review`): `NatsEventBus::new` hands a keyed peer's envelope to the subscriber as a
/// raw payload (it would be written into an agent's terminal input); the sealer's unkeyed-node rule drops it. The bus the composition
/// builds must be the second. This process is UNKEYED (nothing installs a key in the plain tier): a keyed peer's envelope arrives on a
/// sealed subject, and the subscriber of the composed bus never sees it, while a plain message of an unkeyed peer is delivered.
#[tokio::test]
async fn the_composed_bus_drops_a_keyed_peers_envelope_in_an_unkeyed_process() {
    assert!(
        crate::nats_auth::global().is_none(),
        "the plain tier has no key"
    );
    let stub = NatsStub::start().await;
    let composed = compose_bus(&settings_for(&stub.url(), NatsCredentials::None)).await;
    let bus = composed.bus;
    let server = Uuid::new_v4();
    let subject = format!("vezha.tunnel.{server}.to-agent.sess-f1.terminal-data");
    let mut sub = bus
        .subscribe(&vezha_application::Subjects::tunnel_to_agent_all(server))
        .await
        .expect("subscribe");
    // the subscription is on the server: a message of this connection's own comes back
    let marker = vezha_application::Subjects::telemetry_accepted();
    let mut ready = bus
        .subscribe(&vezha_application::SubjectPattern::exact(&marker))
        .await
        .expect("subscribe");
    crate::alert_pipeline::wait_until("both subscriptions", || {
        stub.subscriptions().iter().any(|s| s == marker.as_str())
    })
    .await;
    let _ = &mut ready;
    let envelope = crate::nats_keyed_tests::peer().sign(&subject, b"rm -rf /\n");
    stub.inject(&subject, &envelope);
    stub.inject(&subject, b"ls\n");
    let got = tokio::time::timeout(Duration::from_secs(3), sub.next())
        .await
        .expect("the plain message arrives")
        .expect("open");
    assert_eq!(
        got.payload.as_ref(),
        b"ls\n",
        "the keyed peer's envelope was handed on as a payload (NatsEventBus::new has no unkeyed-node rule)"
    );
    assert!(
        composed
            .nats
            .is_some_and(|nats| nats.counters().dropped_unopened == 1),
        "and it was counted"
    );
}

/// **F3 of the O1a QA**: the counters of the bus reach `/metrics`. With no NATS bus the scrape is the one of a deployment without NATS (no
/// `vezha_nats_` line, headers included: the recorded `/metrics` snapshot does not move); with one, the three counters are read from the
/// adapter at each scrape.
#[tokio::test]
async fn the_counters_of_the_bus_reach_the_scrape_and_only_with_a_nats_bus() {
    let off = crate::metrics::VezhaMetrics::new_with_bus(Default::default(), false, None);
    off.nats.refresh();
    assert!(
        !off.encode().contains("vezha_nats_"),
        "no NATS bus: no NATS series"
    );

    let stub = NatsStub::start().await;
    let composed = compose_bus(&settings_for(&stub.url(), NatsCredentials::None)).await;
    let metrics = crate::metrics::VezhaMetrics::new_with_bus(
        Default::default(),
        false,
        composed.totals_source(),
    );
    let body = metrics.encode();
    for family in [
        "vezha_nats_skipped_malformed",
        "vezha_nats_dropped_unopened",
        "vezha_nats_slow_consumer",
        "vezha_nats_publish_dropped_down",
    ] {
        assert!(
            body.contains(&format!("# TYPE {family} counter")),
            "{family}: {body}"
        );
    }
    let server = Uuid::new_v4();
    let mut sub = composed
        .bus
        .subscribe(&vezha_application::Subjects::tunnel_to_agent_all(server))
        .await
        .expect("subscribe");
    let marker = vezha_application::Subjects::telemetry_accepted();
    let _ready = composed
        .bus
        .subscribe(&vezha_application::SubjectPattern::exact(&marker))
        .await
        .expect("subscribe");
    crate::alert_pipeline::wait_until("both subscriptions", || {
        stub.subscriptions().iter().any(|s| s == marker.as_str())
    })
    .await;
    // a subject the port cannot represent (a wildcard in a delivered subject), an envelope on a sealed subject in an unkeyed process
    stub.inject(&format!("vezha.tunnel.{server}.to-agent.s.>"), b"x");
    let envelope =
        crate::nats_keyed_tests::peer().sign(&format!("vezha.tunnel.{server}.to-agent.s.k"), b"x");
    stub.inject(&format!("vezha.tunnel.{server}.to-agent.s.k"), &envelope);
    stub.inject(&format!("vezha.tunnel.{server}.to-agent.s.k"), b"fine");
    let fine = tokio::time::timeout(Duration::from_secs(3), sub.next())
        .await
        .expect("the plain one arrives")
        .expect("open");
    assert_eq!(fine.payload.as_ref(), b"fine");
    // before the refresh the series still say 0 (they are the adapter's totals at the LAST scrape)
    assert!(
        metrics
            .encode()
            .contains("vezha_nats_skipped_malformed_total 0")
    );
    metrics.nats.refresh();
    let body = metrics.encode();
    assert!(
        body.contains("vezha_nats_skipped_malformed_total 1"),
        "{body}"
    );
    assert!(
        body.contains("vezha_nats_dropped_unopened_total 1"),
        "{body}"
    );
    assert!(body.contains("vezha_nats_slow_consumer_total 0"), "{body}");
    assert!(
        body.contains("vezha_nats_publish_dropped_down_total 0"),
        "{body}"
    );
}

/// The scrape handler refreshes the NATS series before it encodes (the series are the adapter's totals at the scrape), and the business
/// API composes its metrics with the bus it composed (the same adapter instance whose counters the `Ports` bus increments).
#[test]
fn the_scrape_refreshes_the_nats_series_and_the_metrics_are_built_with_the_composed_bus() {
    let handler = include_str!("http/health_docs.rs");
    let refresh = handler
        .find("state.metrics.nats.refresh()")
        .expect("the scrape refreshes the NATS series");
    let encode = handler
        .find("state.metrics.encode()")
        .expect("the scrape encodes");
    assert!(refresh < encode, "refresh BEFORE encode");
    let config = include_str!("bootstrap/config.rs");
    assert!(
        config.contains("composed_bus.totals_source(),"),
        "the metrics of the business API take the adapter instance of the composed bus"
    );
}

/// The production source builds a `NatsEventBus` in ONE place and always with the process-wide sealer: no `NatsEventBus::new(` and no
/// `with_sealer(` anywhere, `AuthSealer::process_wide()` exactly once (in `bootstrap/bus.rs`), `NatsEventBus::connect(` once.
#[test]
fn the_production_source_builds_the_bus_in_one_place_with_the_process_wide_sealer() {
    let mut counted = [
        ("NatsEventBus::new(", 0usize),
        ("with_sealer(", 0),
        ("Arc::new(AuthSealer::process_wide())", 0),
        ("NatsEventBus::connect(", 0),
    ];
    let corpus = production_corpus();
    for (needle, count) in counted.iter_mut() {
        *count = corpus.matches(*needle).count();
    }
    assert_eq!(
        counted,
        [
            ("NatsEventBus::new(", 0),
            ("with_sealer(", 0),
            ("Arc::new(AuthSealer::process_wide())", 1),
            ("NatsEventBus::connect(", 1)
        ],
        "F1: a bus built without the sealer has no unkeyed-node rule"
    );
}

/// The production files that touch NATS, each ONCE (no file is counted twice: a count over the main corpus would see the bootstrap files
/// again), the gRPC module tree as its own corpus.
fn production_corpus() -> String {
    let mut text = String::new();
    text.push_str(crate::source_corpus::GRPC_MODES_PRODUCTION);
    for file in [
        include_str!("alert_eval.rs"),
        include_str!("alert_window/presence_watch.rs"),
        include_str!("notify.rs"),
        include_str!("terminal_audit_mode.rs"),
        include_str!("nats_calls.rs"),
        include_str!("nats_auth.rs"),
        include_str!("app_state.rs"),
        include_str!("metrics.rs"),
        include_str!("bootstrap/bus.rs"),
        include_str!("bootstrap/config.rs"),
        include_str!("bootstrap/enrolment_ingress.rs"),
        include_str!("bootstrap/modes.rs"),
        include_str!("bootstrap/business_api.rs"),
        include_str!("http/ws.rs"),
        include_str!("http/ws_terminal.rs"),
        include_str!("http/server_ops.rs"),
    ] {
        text.push_str(file);
    }
    text
}

// ---------------------------------------------------------------------------------------------
// the census of the modes
// ---------------------------------------------------------------------------------------------

#[test]
fn the_modes_that_hold_the_bus_are_exactly_these() {
    let config = include_str!("bootstrap/config.rs");
    let ingress = include_str!("bootstrap/enrolment_ingress.rs");
    let modes = include_str!("bootstrap/modes.rs");
    let business = include_str!("bootstrap/business_api.rs");
    // business-api: ONE composition, handed to the ports; the embedded ingress and the hub's config relay take it from there
    assert_eq!(
        config.matches("compose_bus(").count(),
        1,
        "business-api composes the bus once"
    );
    assert!(
        config.contains("bus: composed_bus.bus.clone()"),
        "into BusinessAdapters"
    );
    assert!(
        ingress.contains("state.nats()"),
        "the embedded ingress takes the AppState's bus"
    );
    assert!(
        business.contains("state.nats()"),
        "the hub's config relay takes it too"
    );
    // ingress and enrollment: one builder, from the environment
    assert_eq!(
        ingress.matches("compose_bus(").count(),
        1,
        "MODE=ingress and MODE=enrollment share one builder"
    );
    // the two workers
    assert_eq!(
        modes.matches("bootstrap::bus::worker_bus()").count(),
        2,
        "alert-evaluator and notifications"
    );
    // no other composition anywhere: the definition, `worker_bus`'s own call, the business API's and the gRPC builder's
    let all = production_corpus();
    assert_eq!(
        all.matches("compose_bus(").count(),
        4,
        "business-api, the gRPC builder, worker_bus and the definition: no fifth"
    );
    assert_eq!(
        all.matches("worker_bus()").count(),
        3,
        "its definition and the two workers"
    );
    // and the client crate is named by no production file (A1 of the O1a QA): the adapter is the only user
    // (comment lines may name it: the doc of a type that used to be the client)
    for text in [&all, crate::source_corpus::MAIN] {
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("async_nats"),
            "a production file of the backend names the async_nats client"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// A8: the disabled bus, against each of today's `None` behaviours
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_rule_announcement_with_no_nats_publishes_nothing_and_returns() {
    let disabled = crate::nats_stub::disabled_bus();
    // the holder's view of a disabled bus is `None`, and `None` is a no-op beyond the local invalidation
    crate::alert_eval::announce_rules_changed(
        crate::configured(&disabled).as_ref(),
        Uuid::new_v4(),
    )
    .await;
}

#[tokio::test]
async fn the_relay_with_a_disabled_bus_answers_502_agent_not_connected_like_a_deployment_without_nats()
 {
    // `execute_agent_command` never reaches the bus with `None`; and if a caller did hand the disabled bus to the relay, the answer is
    // the same code and text as the `None` branch (`ERR_AGENT_NOT_CONNECTED`, "Agent not connected")
    let disabled = crate::nats_stub::disabled_bus();
    let result = crate::execute_command_via_nats(
        &disabled,
        Uuid::new_v4(),
        5,
        std::collections::HashMap::new(),
    )
    .await;
    let Err(error) = result else {
        panic!("a disabled bus ran a command")
    };
    assert_eq!(error.status, axum::http::StatusCode::BAD_GATEWAY);
    assert_eq!(error.code, crate::codes::ERR_AGENT_NOT_CONNECTED);
    assert_eq!(error.message, "Agent not connected");
}

// (the ingress listener with no NATS - "NATS relay disabled (no client)", no subscription - is pinned inside the gRPC tree, where the
// listener is visible: `grpc_modes::nats_dispatch::o1b_golden_tests::golden_the_listener_with_no_nats_logs_relay_disabled_...`)
