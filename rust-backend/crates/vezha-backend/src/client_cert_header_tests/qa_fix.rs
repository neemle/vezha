//! VEZHA-177 QA-fix batch (branch `run8-c177fix`): the effective-mode gauge, the strict start, the
//! backdated `notBefore` with the verifier's clock skew, and the renewal's log line.

use super::*;
use crate::auth_db_outage_tests::LogBuffer;
use crate::ca::AGENT_CERT_BACKDATE_SECS;
use crate::client_cert_header::{CLOCK_SKEW_SECS, ClientCertRuntime};

const LONG: &str = "0123456789abcdef0123";

fn env_of(
    pairs: &'static [(&'static str, &'static str)],
) -> impl Fn(&str) -> Option<String> + 'static {
    move |key: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_string())
    }
}

/// The value of one series of `vezha_agent_client_cert_mode` in a scrape.
fn mode_series(scrape: &str, mode: &str) -> Option<i64> {
    let prefix = format!("vezha_agent_client_cert_mode{{mode=\"{mode}\"}} ");
    scrape
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|value| value.trim().parse().expect("an integer"))
}

fn modes(scrape: &str) -> [Option<i64>; 3] {
    ["off", "observe", "enforce"].map(|mode| mode_series(scrape, mode))
}

// --- item 2: the effective mode is visible ---------------------------------------------------

#[test]
fn the_effective_mode_is_exported_and_an_enforce_without_a_secret_reads_off() {
    let metrics = crate::metrics::VezhaMetrics::new(Default::default());
    let scrape = metrics.encode();
    assert!(
        scrape.contains("# TYPE vezha_agent_client_cert_mode gauge"),
        "{scrape}"
    );
    assert_eq!(
        scrape
            .matches("# TYPE vezha_agent_client_cert_mode ")
            .count(),
        1,
        "registered once"
    );
    assert_eq!(
        modes(&scrape),
        [None, None, None],
        "no series until a runtime is built on this handle (a process that serves no gRPC claims no mode)"
    );

    // `enforce` asked for, no usable secret: the process degrades to `off` and the gauge says so
    for secret in [None, Some("short")] {
        let pairs: &'static [(&str, &str)] = match secret {
            None => &[("CLIENT_CERT_MODE", "enforce")],
            Some(_) => &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_PROXY_SECRET", "short"),
            ],
        };
        let config = ClientCertConfig::from_lookup(&env_of(pairs));
        let _runtime = ClientCertRuntime::new(config, metrics.client_cert.clone());
        assert_eq!(
            modes(&metrics.encode()),
            [Some(1), Some(0), Some(0)],
            "effective off"
        );
    }
    // the same variables with a usable secret: effective enforce, the other two are 0
    let ok: &'static [(&str, &str)] = &[
        ("CLIENT_CERT_MODE", "enforce"),
        ("CLIENT_CERT_PROXY_SECRET", LONG),
    ];
    let _runtime = ClientCertRuntime::new(
        ClientCertConfig::from_lookup(&env_of(ok)),
        metrics.client_cert.clone(),
    );
    assert_eq!(modes(&metrics.encode()), [Some(0), Some(0), Some(1)]);
    // observe, and a typo (which is off)
    let observe: &'static [(&str, &str)] = &[("CLIENT_CERT_MODE", "Observe")];
    let _runtime = ClientCertRuntime::new(
        ClientCertConfig::from_lookup(&env_of(observe)),
        metrics.client_cert.clone(),
    );
    assert_eq!(modes(&metrics.encode()), [Some(0), Some(1), Some(0)]);
    let typo: &'static [(&str, &str)] = &[("CLIENT_CERT_MODE", "enforse")];
    let _runtime = ClientCertRuntime::new(
        ClientCertConfig::from_lookup(&env_of(typo)),
        metrics.client_cert.clone(),
    );
    assert_eq!(modes(&metrics.encode()), [Some(1), Some(0), Some(0)]);
    // exactly three series, the counter family untouched
    let scrape = metrics.encode();
    assert_eq!(scrape.matches("vezha_agent_client_cert_mode{").count(), 3);
    assert!(!scrape.contains("vezha_agent_client_cert_total"));
}

#[test]
fn the_runtime_without_a_scrape_handle_and_the_default_runtime_are_off() {
    let metrics = crate::metrics::VezhaMetrics::new(Default::default());
    // a runtime of its own counter never touches the scrape
    let _off = ClientCertRuntime::off();
    assert_eq!(modes(&metrics.encode()), [None, None, None]);
    let _on = ClientCertRuntime::new(ClientCertConfig::default(), metrics.client_cert.clone());
    assert_eq!(modes(&metrics.encode()), [Some(1), Some(0), Some(0)]);
}

// --- item 2: the strict start ----------------------------------------------------------------

#[test]
fn strict_start_refuses_an_enforce_that_cannot_be_honoured_and_the_default_keeps_the_degrade() {
    let secret_text = "typo-secret"; // shorter than 16 bytes
    let checked = |pairs: &'static [(&'static str, &'static str)]| {
        ClientCertConfig::from_lookup_checked(&env_of(pairs))
    };
    // the default (strict unset, blank, 0, false): the fallback to `off` stays, as before
    for strict in [None, Some(""), Some("0"), Some("false"), Some("  FALSE ")] {
        let pairs: &'static [(&str, &str)] = match strict {
            None => &[("CLIENT_CERT_MODE", "enforce")],
            Some("") => &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_STRICT_START", ""),
            ],
            Some("0") => &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_STRICT_START", "0"),
            ],
            Some("false") => &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_STRICT_START", "false"),
            ],
            Some(_) => &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_STRICT_START", "  FALSE "),
            ],
        };
        let config = checked(pairs).unwrap_or_else(|e| panic!("{strict:?} must degrade: {e}"));
        assert_eq!(config.mode, ClientCertMode::Off, "{strict:?}");
    }
    // strict: `enforce` without a secret, with a short secret, a typo of the mode
    let strict_cases: [&'static [(&'static str, &'static str)]; 4] = [
        &[
            ("CLIENT_CERT_MODE", "enforce"),
            ("CLIENT_CERT_STRICT_START", "1"),
        ],
        &[
            ("CLIENT_CERT_MODE", "enforce"),
            ("CLIENT_CERT_PROXY_SECRET", "typo-secret"),
            ("CLIENT_CERT_STRICT_START", "1"),
        ],
        &[
            ("CLIENT_CERT_MODE", "Enforce"),
            ("CLIENT_CERT_PROXY_SECRET", "   "),
            ("CLIENT_CERT_STRICT_START", "TRUE"),
        ],
        &[
            ("CLIENT_CERT_MODE", "enforse"),
            ("CLIENT_CERT_PROXY_SECRET", LONG),
            ("CLIENT_CERT_STRICT_START", "1"),
        ],
    ];
    for pairs in strict_cases {
        let error = match checked(pairs) {
            Ok(config) => panic!("strict must refuse {pairs:?}, got {:?}", config.mode),
            Err(error) => error,
        };
        assert!(error.contains("CLIENT_CERT_STRICT_START"), "{error}");
        assert!(error.contains("refusing to start"), "{error}");
        assert!(
            !error.contains(secret_text) && !error.contains(LONG),
            "the message names no secret: {error}"
        );
    }
    // strict and everything is honourable: it starts, in the mode asked for
    let honoured: [(&'static [(&'static str, &'static str)], ClientCertMode); 4] = [
        (
            &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_PROXY_SECRET", LONG),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
            ClientCertMode::Enforce,
        ),
        (
            &[
                ("CLIENT_CERT_MODE", "observe"),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
            ClientCertMode::Observe,
        ),
        (&[("CLIENT_CERT_STRICT_START", "1")], ClientCertMode::Off),
        (
            &[
                ("CLIENT_CERT_MODE", "off"),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
            ClientCertMode::Off,
        ),
    ];
    for (pairs, mode) in honoured {
        assert_eq!(
            checked(pairs)
                .unwrap_or_else(|e| panic!("{pairs:?} starts: {e}"))
                .mode,
            mode
        );
    }
    // a value of the switch that is neither 0 nor 1 stops the start (a typo of a safety switch is
    // not "not strict")
    let error = checked(&[("CLIENT_CERT_STRICT_START", "yes")])
        .err()
        .expect("`yes` is refused");
    assert!(error.contains("CLIENT_CERT_STRICT_START"), "{error}");
}

// --- item 3: clock skew -----------------------------------------------------------------------

#[test]
fn a_certificate_is_backdated_at_mint_and_keeps_its_thirty_days() {
    let ca = test_material();
    let minted = mint_agent_cert(&ca, Uuid::new_v4()).expect("mint");
    let at = time::OffsetDateTime::now_utc();
    let back = (at - minted.not_before).whole_seconds();
    assert!(
        (AGENT_CERT_BACKDATE_SECS..AGENT_CERT_BACKDATE_SECS + 5).contains(&back),
        "notBefore is {back} s before now (expected {AGENT_CERT_BACKDATE_SECS})"
    );
    assert_eq!(
        minted.not_after - minted.not_before,
        time::Duration::days(30),
        "the life is exactly 30 days from the backdated start"
    );
    assert_eq!(AGENT_CERT_BACKDATE_SECS, 60);
    assert_eq!(CLOCK_SKEW_SECS, 60);
}

#[test]
fn a_certificate_minted_now_is_ok_for_a_verifier_a_little_behind_and_not_yet_valid_for_one_far_behind()
 {
    let ca = test_material();
    let server = Uuid::new_v4();
    let minted = mint_agent_cert(&ca, server).expect("mint");
    let map = proxied(&minted.cert_pem);
    let at = |behind: i64| inspect(&map, &config(), &ca.cert_pem, server, now() - behind);
    assert!(at(0).is_ok());
    // 30 s behind: fine
    assert!(at(30).is_ok(), "clock 30 s behind");
    // backdating (60 s) plus the verifier's skew (60 s): up to 2 minutes
    assert!(at(100).is_ok(), "clock 100 s behind");
    // 5 minutes behind: not valid yet
    let (outcome, word) = at(300).expect_err("5 minutes behind");
    assert_eq!(outcome, Outcome::InvalidChain);
    assert_eq!(word, "certificate is not valid yet");
    assert!(at(150).is_err(), "150 s is past backdate + skew");
    assert!(at(3600).is_err());
}

#[test]
fn the_verifiers_own_skew_is_sixty_seconds_for_a_certificate_without_the_backdate() {
    let ca = test_material();
    let server = Uuid::new_v4();
    // a certificate that starts at the minting second (what this build minted before the fix)
    let mut spec = Spec::for_server(server);
    spec.not_before = time::OffsetDateTime::now_utc();
    let (pem, _) = leaf(&ca, &spec);
    let map = proxied(&pem);
    let at = |behind: i64| inspect(&map, &config(), &ca.cert_pem, server, now() - behind);
    assert!(at(0).is_ok());
    assert!(at(30).is_ok(), "clock 30 s behind: ok");
    let (outcome, word) = at(90).expect_err("90 s behind");
    assert_eq!(outcome, Outcome::InvalidChain);
    assert_eq!(word, "certificate is not valid yet");
    assert!(at(300).is_err(), "5 minutes behind: not yet valid");
    // the tolerance is one-sided: the END of the life is exact
    let mut spec = Spec::for_server(server);
    spec.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(31);
    spec.not_after = time::OffsetDateTime::now_utc() - time::Duration::seconds(30);
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::Expired);
    // a certificate whose start is well in the future is not valid yet (and is not `expired`)
    let mut spec = Spec::for_server(server);
    spec.not_before = time::OffsetDateTime::now_utc() + time::Duration::minutes(10);
    spec.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(30);
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::InvalidChain);
    // a certificate of another CA does not become valid through the skew
    let impostor = test_material();
    let mut spec = Spec::for_server(server);
    spec.not_before = time::OffsetDateTime::now_utc() + time::Duration::seconds(30);
    let (pem, _) = leaf(&impostor, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::InvalidChain);
}

// --- item 5: the renewal's log line ------------------------------------------------------------

#[test]
fn the_renewal_line_names_the_serial_presented_and_the_serial_issued_and_nothing_secret() {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let runtime = ClientCertRuntime::new(
        ClientCertConfig::new(ClientCertMode::Observe, Some(SECRET)),
        Default::default(),
    );
    let server = Uuid::new_v4();
    let presented = "00ab12cd34ef56ab12cd34ef56ab12cd";
    let issued = "7f00112233445566778899aabbccddee";
    runtime.log_renewal(server, Some(presented), issued);
    let text = buffer.text();
    let line = text
        .lines()
        .find(|l| l.contains("client certificate renewed"))
        .expect("the renewal line");
    assert!(
        line.contains(&format!("presented_serial={}", normalize_serial(presented))),
        "{line}"
    );
    assert!(line.contains(&format!("issued_serial={issued}")), "{line}");
    assert!(line.contains(&server.to_string()), "{line}");
    assert!(
        !text.contains(SECRET) && !text.to_lowercase().contains("x-vezha-proxy-secret"),
        "{text}"
    );
    // no certificate verified for the call: the line says so
    runtime.log_renewal(server, None, issued);
    assert!(
        buffer.text().contains("presented_serial=none"),
        "{}",
        buffer.text()
    );
}
