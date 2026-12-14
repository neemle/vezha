//! VEZHA-177 independent QA (branch `run8-c177-qa`), the database tier: the behaviour the dev's
//! tests assert only as a source order. A call refused for its certificate burns no proof; a proof
//! that was admitted is spent whatever the certificate said; a revocation is effective on the very
//! next call; a CA that cannot be loaded is closed in `enforce` and open in `observe`.

use super::*;
use crate::fake_agent::sign_hello;

fn proven_hello(server: Uuid, secret_hex: &str) -> grpc::Hello {
    let nonce = Uuid::new_v4().simple().to_string();
    sign_hello(
        default_hello(server),
        secret_hex,
        &nonce,
        datetime::unix_now(),
    )
}

async fn admit_hello(
    rig: &Rig,
    state: &Arc<GrpcRuntimeState>,
    hello: &grpc::Hello,
    map: &HeaderMap,
) -> (Option<Uuid>, grpc::Welcome) {
    let metadata = tonic::metadata::MetadataMap::from_headers(map.clone());
    let cert_headers = state.client_cert_headers(&metadata);
    resolve_admission(
        &rig.db,
        hello,
        None,
        None,
        &state.hello_replay,
        state.mcp_store(),
        &*rig.runtime,
        cert_headers.as_ref().map(|h| (&**state, h)),
    )
    .await
    .expect("an answer, whatever it is")
}

/// `enforce`, a Hello that PROVES the identity secret: refused without the certificate and with
/// the certificate of another server, and the very same proof is admitted once the right
/// certificate comes with it, and only once.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn client_cert_qa_a_hello_refused_for_its_certificate_burns_no_proof() {
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let ca = state.ca().await.expect("the CA");
    let good = mint_agent_cert(&ca, rig.enrolled).expect("mint");
    let good_map = headers(Some(SECRET), Some(&traefik_value(&good.cert_pem)));
    let (other_pem, _) = leaf(&ca, &Spec::for_server(Uuid::new_v4()));
    let other_map = headers(Some(SECRET), Some(&traefik_value(&other_pem)));
    let hello = proven_hello(rig.enrolled, ENROLLED_SECRET_HEX);

    for (label, map) in [
        ("no headers", HeaderMap::new()),
        (
            "the proxy vouches, no certificate",
            headers(Some(SECRET), None),
        ),
        ("another server's certificate", other_map),
    ] {
        let (server, welcome) = admit_hello(&rig, &state, &hello, &map).await;
        assert_eq!(server, None, "{label}");
        assert_eq!(welcome, identity_refusal(), "{label}");
    }
    // the proof was not spent by the refusals above
    let (server, welcome) = admit_hello(&rig, &state, &hello, &good_map).await;
    assert_eq!(
        server,
        Some(rig.enrolled),
        "the same proof with the right certificate"
    );
    assert_eq!(welcome.admission, 1);
    // and it is spent now, certificate or not
    let (server, welcome) = admit_hello(&rig, &state, &hello, &good_map).await;
    assert_eq!(server, None, "a replay of an admitted proof");
    assert_eq!(welcome, identity_refusal());
    assert_eq!(
        cert.counted(Outcome::Ok),
        2,
        "the check runs before the replay memory"
    );
}

/// `observe` never refuses, and a proof that was admitted is spent exactly as without the feature.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn client_cert_qa_observe_admits_a_proven_hello_with_any_certificate_and_the_proof_is_spent()
{
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    let hello = proven_hello(rig.enrolled, ENROLLED_SECRET_HEX);
    let none = HeaderMap::new();
    let (server, _) = admit_hello(&rig, &state, &hello, &none).await;
    assert_eq!(server, Some(rig.enrolled));
    assert_eq!(cert.counted(Outcome::NotForwarded), 1);
    let (server, welcome) = admit_hello(&rig, &state, &hello, &none).await;
    assert_eq!(server, None, "replay refused");
    assert_eq!(welcome, identity_refusal());
    // a wrong proof is refused before the certificate is looked at: nothing is counted for it
    let wrong = proven_hello(rig.enrolled, OTHER_SECRET_HEX);
    let before = total(&cert);
    let (server, _) = admit_hello(&rig, &state, &wrong, &none).await;
    assert_eq!(server, None);
    assert_eq!(
        total(&cert),
        before,
        "an unauthenticated call is not counted"
    );
    // an unknown server id likewise
    let stranger = proven_hello(Uuid::new_v4(), ENROLLED_SECRET_HEX);
    let (server, _) = admit_hello(&rig, &state, &stranger, &none).await;
    assert_eq!(server, None);
    assert_eq!(total(&cert), before, "an unknown server is not counted");
}

/// `enforce`, a renewal: refused for its certificate it burns no proof, admitted with the right
/// certificate it is spent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn client_cert_qa_a_renewal_refused_for_its_certificate_burns_no_proof() {
    let rig = rig().await;
    let (state, _cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let ca = state.ca().await.expect("the CA");
    let good = mint_agent_cert(&ca, rig.enrolled).expect("mint");
    let good_map = headers(Some(SECRET), Some(&traefik_value(&good.cert_pem)));
    let request = renewal(rig.enrolled, ENROLLED_SECRET_HEX);
    for map in [HeaderMap::new(), headers(Some(SECRET), None)] {
        renew(&state, &request, &map)
            .await
            .expect_err("refused for its certificate");
    }
    renew(&state, &request, &good_map)
        .await
        .expect("the same proof with the right certificate renews");
    renew(&state, &request, &good_map)
        .await
        .expect_err("the proof is spent");
}

/// A revocation is effective on the very next call (no cache), in `enforce`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn client_cert_qa_a_revocation_takes_effect_on_the_next_call() {
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let ca = state.ca().await.expect("the CA");
    let minted = mint_agent_cert(&ca, rig.legacy).expect("mint");
    let map = headers(Some(SECRET), Some(&traefik_value(&minted.cert_pem)));
    assert_eq!(
        admit(&rig, &state, rig.legacy, &map).await.0,
        Some(rig.legacy)
    );
    // the serial as the owner will have it: the raw bytes of MintCertResponse.serial in hex
    assert!(
        revoke(
            &*rig.runtime,
            &minted.serial_hex,
            Some(rig.legacy),
            "stolen"
        )
        .await
        .unwrap()
    );
    let (server, welcome) = admit(&rig, &state, rig.legacy, &map).await;
    assert_eq!(server, None);
    assert_eq!(welcome, identity_refusal());
    assert_eq!(cert.counted(Outcome::Revoked), 1);
    // another certificate of the same server is not affected
    let again = mint_agent_cert(&ca, rig.legacy).expect("mint");
    let map = headers(Some(SECRET), Some(&traefik_value(&again.cert_pem)));
    assert_eq!(
        admit(&rig, &state, rig.legacy, &map).await.0,
        Some(rig.legacy)
    );
}

/// A CA that cannot be loaded: `enforce` refuses (closed), `observe` admits and counts nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn client_cert_qa_a_ca_that_cannot_be_loaded_is_closed_in_enforce_and_open_in_observe() {
    let rig = rig().await;
    let (enforcing, enforce_cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let (observing, observe_cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    // neither runtime has loaded the CA yet; the table that holds it goes away
    rig.db
        .batch_execute("DROP TABLE ca_credentials")
        .await
        .expect("drop the CA table");
    let map = headers(Some(SECRET), Some("anything"));
    let (server, welcome) = admit(&rig, &enforcing, rig.legacy, &map).await;
    assert_eq!(server, None, "enforce fails closed");
    assert_eq!(welcome, identity_refusal());
    let (server, _) = admit(&rig, &observing, rig.legacy, &map).await;
    assert_eq!(server, Some(rig.legacy), "observe fails open");
    assert_eq!(total(&enforce_cert), 0);
    assert_eq!(total(&observe_cert), 0, "no verdict, nothing counted");
}
