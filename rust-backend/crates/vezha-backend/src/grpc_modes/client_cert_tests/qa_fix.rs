//! VEZHA-177 QA-fix batch (branch `run8-c177fix`): the strict start and the effective-mode gauge
//! through the very function both gRPC modes start from (plain tier, a fake database), and the
//! renewal's line, the backdated certificate and the unrevoked predecessor through the real
//! `MintCert` renewal (DB tier).

use super::*;
use crate::auth_db_outage_tests::LogBuffer;
use crate::db_fault_harness::FaultyPostgres;

const LONG: &str = "0123456789abcdef0123";

/// The runtime the process builds (`grpc_runtime_from_parts`, as `MODE=enrollment` or `MODE=ingress`
/// start it) from the given environment.
async fn started(
    pairs: &'static [(&'static str, &'static str)],
    ingress: bool,
) -> Result<GrpcRuntimeState, String> {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::new(fake.url(), "client-cert-fix")
        .await
        .expect("a pool");
    let lookup = move |key: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_string())
    };
    crate::grpc_runtime_from_parts(
        pool,
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
        (!ingress).then(|| Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0))),
        ingress.then(|| Arc::new(IngressGuard::new(IngressLimits::default(), 0))),
        crate::app_state::unwired_ports().mcp_store.clone(),
        crate::app_state::unwired_ports().agent_runtime.clone(),
        &lookup,
    )
}

#[tokio::test]
async fn both_modes_refuse_to_start_on_an_unhonourable_enforce_only_when_strict() {
    for ingress in [false, true] {
        // default: the degrade to `off`, as before this batch
        let state = started(&[("CLIENT_CERT_MODE", "enforce")], ingress)
            .await
            .unwrap_or_else(|e| panic!("ingress={ingress}: the default must start: {e}"));
        assert_eq!(state.client_cert.mode(), ClientCertMode::Off);
        // strict: the process does not start
        let refused: [&'static [(&'static str, &'static str)]; 2] = [
            &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
            &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_PROXY_SECRET", "too-short"),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
        ];
        for pairs in refused {
            let error = started(pairs, ingress)
                .await
                .err()
                .unwrap_or_else(|| panic!("ingress={ingress}: strict must refuse {pairs:?}"));
            assert!(error.contains("CLIENT_CERT_STRICT_START"), "{error}");
            assert!(error.contains("CLIENT_CERT_PROXY_SECRET"), "{error}");
            assert!(!error.contains("too-short"), "no secret in the message");
        }
        // strict and honourable: it starts and enforces
        let state = started(
            &[
                ("CLIENT_CERT_MODE", "enforce"),
                ("CLIENT_CERT_PROXY_SECRET", LONG),
                ("CLIENT_CERT_STRICT_START", "1"),
            ],
            ingress,
        )
        .await
        .expect("strict and honourable starts");
        assert_eq!(state.client_cert.mode(), ClientCertMode::Enforce);
    }
}

/// The embedded ingress is built by the same function and then `with_client_cert_outcomes` hands it
/// the counter of the scrape: the gauge of that scrape must show the EFFECTIVE mode.
#[tokio::test]
async fn the_scrape_of_the_embedded_ingress_shows_the_effective_mode() {
    let metrics = crate::metrics::VezhaMetrics::new(Default::default());
    let state = started(&[("CLIENT_CERT_MODE", "enforce")], true)
        .await
        .expect("the default starts")
        .with_client_cert_outcomes(metrics.client_cert.clone());
    assert_eq!(state.client_cert.mode(), ClientCertMode::Off);
    let scrape = metrics.encode();
    for (mode, value) in [("off", 1), ("observe", 0), ("enforce", 0)] {
        assert!(
            scrape.contains(&format!(
                "vezha_agent_client_cert_mode{{mode=\"{mode}\"}} {value}"
            )),
            "{mode}: {scrape}"
        );
    }
    let honoured = started(
        &[
            ("CLIENT_CERT_MODE", "enforce"),
            ("CLIENT_CERT_PROXY_SECRET", LONG),
        ],
        true,
    )
    .await
    .expect("enforce with a secret starts")
    .with_client_cert_outcomes(metrics.client_cert.clone());
    assert_eq!(honoured.client_cert.mode(), ClientCertMode::Enforce);
    let scrape = metrics.encode();
    assert!(
        scrape.contains("vezha_agent_client_cert_mode{mode=\"enforce\"} 1"),
        "{scrape}"
    );
    assert!(
        scrape.contains("vezha_agent_client_cert_mode{mode=\"off\"} 0"),
        "{scrape}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_renewal_logs_the_presented_and_the_issued_serial_issues_a_backdated_certificate_and_revokes_nothing()
 {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let rig = rig().await;
    let server = rig.enrolled;
    let (observing, _cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    let ca = observing.ca().await.unwrap();
    let old = mint_agent_cert(&ca, server).unwrap();
    let old_map = headers(Some(SECRET), Some(&traefik_value(&old.cert_pem)));

    let response = renew(&observing, &renewal(server, ENROLLED_SECRET_HEX), &old_map)
        .await
        .expect("observe renews");
    let text = buffer.text();
    let line = text
        .lines()
        .find(|l| l.contains("client certificate renewed"))
        .unwrap_or_else(|| panic!("a renewal line: {text}"));
    assert!(
        line.contains(&format!(
            "presented_serial={}",
            normalize_serial(&old.serial_hex)
        )),
        "{line}"
    );
    assert!(
        line.contains(&format!(
            "issued_serial={}",
            normalize_serial(&response.serial)
        )),
        "{line}"
    );
    assert_ne!(old.serial_hex, response.serial, "a new certificate");
    assert!(line.contains(&server.to_string()), "{line}");
    // nothing secret: neither the proxy secret, nor the identity secrets, nor key material
    for secret in [
        SECRET,
        ENROLLED_SECRET_HEX,
        response.identity_secret_hex.as_str(),
        "PRIVATE KEY",
    ] {
        assert!(!text.contains(secret), "the log names a secret");
    }
    // the predecessor is NOT revoked by the renewal (documented: it lives out its 30 days)
    assert!(!is_revoked(&*rig.runtime, &old.serial_hex).await.unwrap());
    assert!(!is_revoked(&*rig.runtime, &response.serial).await.unwrap());

    // the certificate MintCert issues starts a minute before now and still lives 30 days
    let not_before = response.not_before.as_ref().expect("not_before").seconds;
    let not_after = response.not_after.as_ref().expect("not_after").seconds;
    let behind = datetime::unix_now() - not_before;
    assert!(
        (60..120).contains(&behind),
        "notBefore is backdated by 60 s, saw {behind}"
    );
    assert_eq!(not_after - not_before, 30 * 86_400);
    // and a verifier whose clock is 30 s behind accepts it (5 minutes behind: not yet valid)
    let new_pem = String::from_utf8(response.client_cert_pem.clone()).unwrap();
    let new_map = headers(Some(SECRET), Some(&traefik_value(&new_pem)));
    let config = ClientCertConfig::new(ClientCertMode::Observe, Some(SECRET));
    let verify_at = |behind: i64| {
        crate::client_cert_header::inspect(
            &new_map,
            &config,
            &ca.cert_pem,
            server,
            datetime::unix_now() - behind,
        )
    };
    assert!(verify_at(30).is_ok(), "clock 30 s behind");
    assert!(verify_at(300).is_err(), "clock 5 minutes behind");

    // no certificate verified for the call: the line says `none`
    renew(
        &observing,
        &renewal(server, ENROLLED_SECRET_HEX),
        &headers(Some(SECRET), None),
    )
    .await
    .expect("observe renews without a certificate");
    assert!(
        buffer.text().contains("presented_serial=none"),
        "{}",
        buffer.text()
    );

    // `off` does not look at the certificate and writes no such line; a refusal in `enforce` neither
    let before = buffer.text().matches("client certificate renewed").count();
    let (off, _) = runtime_in(&rig, ClientCertMode::Off, None);
    renew(&off, &renewal(server, ENROLLED_SECRET_HEX), &old_map)
        .await
        .expect("off renews");
    let (enforcing, _) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    renew(
        &enforcing,
        &renewal(server, ENROLLED_SECRET_HEX),
        &headers(Some(SECRET), None),
    )
    .await
    .expect_err("enforce refuses a renewal without a certificate");
    assert_eq!(
        buffer.text().matches("client certificate renewed").count(),
        before,
        "no renewal line for `off` or for a refused renewal"
    );
}
