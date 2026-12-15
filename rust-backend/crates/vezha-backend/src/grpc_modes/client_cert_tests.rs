//! The forwarded client certificate on the real admission paths, against a real Postgres
//! (VEZHA-177, slice M1): the Hello of `resolve_admission` and the renewal of
//! `identity_rotation::renew`, each in `off`, `observe` and `enforce`, and the revocation store.
//! The pure parse and verification are in `client_cert_header_tests.rs`.
//!
//! Every runtime of a test has a counter of its own (`ClientCertRuntime::new(.., Default::default())`):
//! nothing here reads a process-wide counter. The headers reach the admission the way the handler
//! hands them over: through `GrpcRuntimeState::client_cert_headers`, which is `None` in `off`.

use super::*;
use crate::PgPool;
use crate::ca::mint_agent_cert;
use crate::client_cert_header::{
    ClientCertConfig, ClientCertMode, ClientCertRuntime, Outcome, is_revoked, normalize_serial,
    revoke,
};
use crate::client_cert_header_tests::{SECRET, Spec, headers, leaf, traefik_value};
use crate::fake_agent::default_hello;
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;
use axum::http::HeaderMap;

mod qa;
mod qa_fix;
mod qa_sraw7;

const ENROLLED_SECRET_HEX: &str =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OTHER_SECRET_HEX: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

struct Rig {
    _test_db: TestDb,
    db: tokio_postgres::Client,
    pool: PgPool,
    /// The agent runtime over the same database (VEZHA-29 S-RAW-7: the revocation store and the hello admission are the port's).
    runtime: Arc<dyn vezha_application::AgentRuntime>,
    /// A server with no identity secret that has been seen (admitted on its id: the Hello needs no
    /// HMAC here, so the tests are about the certificate only).
    legacy: Uuid,
    /// A server with the identity secret `ENROLLED_SECRET_HEX` (the renewal's server).
    enrolled: Uuid,
}

async fn rig() -> Rig {
    let test_db = TestDb::create().await.expect("create the test database");
    let db = crate::connect_postgres(test_db.url(), "client-cert-rig")
        .await
        .expect("connect to the test database");
    let owner = SeedUser::new("owner-cc@vezha.test");
    owner.insert(&db).await;
    let cluster = Uuid::new_v4();
    db.execute(
        "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ($1, $2, 'c_cc', 300)",
        &[&cluster, &owner.id],
    )
    .await
    .expect("seed the cluster");
    let (legacy, enrolled) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, name, secret, seen) in [
        (
            legacy,
            "s_legacy",
            "NULL".to_string(),
            "TIMESTAMPTZ '2000-01-01'",
        ),
        (
            enrolled,
            "s_enrolled",
            format!("decode('{ENROLLED_SECRET_HEX}', 'hex')"),
            "NULL",
        ),
    ] {
        db.batch_execute(&format!(
            "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode, identity_secret, last_seen_at)
               VALUES ('{id}', '{cluster}', '{name}', '{name}.test', 'linux', '', FALSE, 'Active', TRUE, {secret}, {seen});"
        ))
        .await
        .expect("seed a server");
    }
    let runtime = crate::bootstrap::config::open_agent_runtime(test_db.url(), 4)
        .expect("the agent runtime over the test database");
    let pool = PgPool::new(test_db.url(), "client-cert-pool")
        .await
        .expect("a pool");
    Rig {
        _test_db: test_db,
        db,
        pool,
        runtime,
        legacy,
        enrolled,
    }
}

/// A runtime in `mode` with its own counter, over the rig's database.
fn runtime_in(
    rig: &Rig,
    mode: ClientCertMode,
    secret: Option<&str>,
) -> (Arc<GrpcRuntimeState>, Arc<ClientCertRuntime>) {
    let cert = Arc::new(ClientCertRuntime::new(
        ClientCertConfig::new(mode, secret),
        Default::default(),
    ));
    let state = GrpcRuntimeState::new(
        rig.pool.clone(),
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    )
    .with_agent_runtime(rig.runtime.clone())
    .with_client_cert(cert.clone());
    (Arc::new(state), cert)
}

/// The Hello of `server` through the admission, with `map` as the headers of the call.
async fn admit(
    rig: &Rig,
    state: &Arc<GrpcRuntimeState>,
    server: Uuid,
    map: &HeaderMap,
) -> (Option<Uuid>, grpc::Welcome) {
    let metadata = tonic::metadata::MetadataMap::from_headers(map.clone());
    let cert_headers = state.client_cert_headers(&metadata);
    resolve_admission(
        &rig.db,
        &default_hello(server),
        None,
        None,
        &state.hello_replay,
        (state.mcp_store(), &*rig.runtime),
        cert_headers.as_ref().map(|h| (&**state, h)),
    )
    .await
    .expect("an answer, whatever it is")
}

struct Case {
    label: &'static str,
    outcome: Outcome,
    map: HeaderMap,
}

/// One call for every outcome of the closed set, all for the server `rig.legacy`.
async fn cases(rig: &Rig, state: &Arc<GrpcRuntimeState>) -> Vec<Case> {
    let ca = state.ca().await.expect("the CA of the test database");
    let server = rig.legacy;
    let proxied = |pem: &str| headers(Some(SECRET), Some(&traefik_value(pem)));
    let minted = mint_agent_cert(&ca, server).expect("mint");
    let ok = proxied(&minted.cert_pem);
    let at = time::OffsetDateTime::now_utc();
    let mut expired = Spec::for_server(server);
    expired.not_before = at - time::Duration::days(40);
    expired.not_after = at - time::Duration::hours(1);
    let (expired_pem, _) = leaf(&ca, &expired);
    let (other_pem, _) = leaf(&ca, &Spec::for_server(Uuid::new_v4()));
    let revoked = mint_agent_cert(&ca, server).expect("mint");
    assert!(
        revoke(&*rig.runtime, &revoked.serial_hex, Some(server), "test")
            .await
            .expect("revoke")
    );
    vec![
        Case {
            label: "a good certificate of the server",
            outcome: Outcome::Ok,
            map: ok,
        },
        Case {
            label: "the proxy vouches and forwards no certificate",
            outcome: Outcome::Missing,
            map: headers(Some(SECRET), None),
        },
        Case {
            label: "garbage",
            outcome: Outcome::InvalidChain,
            map: headers(Some(SECRET), Some("garbage")),
        },
        Case {
            label: "expired",
            outcome: Outcome::Expired,
            map: proxied(&expired_pem),
        },
        Case {
            label: "the certificate of another server",
            outcome: Outcome::WrongServer,
            map: proxied(&other_pem),
        },
        Case {
            label: "a revoked serial of the right server",
            outcome: Outcome::Revoked,
            map: proxied(&revoked.cert_pem),
        },
        Case {
            label: "a forged header with a wrong secret",
            outcome: Outcome::BadSecret,
            map: headers(
                Some("not-the-proxy-secret-at-all"),
                Some(&traefik_value(&minted.cert_pem)),
            ),
        },
        Case {
            label: "a forged header with no secret header",
            outcome: Outcome::NotForwarded,
            map: headers(None, Some(&traefik_value(&minted.cert_pem))),
        },
    ]
}

const ALL: [Outcome; 8] = [
    Outcome::Ok,
    Outcome::Missing,
    Outcome::InvalidChain,
    Outcome::Expired,
    Outcome::WrongServer,
    Outcome::Revoked,
    Outcome::BadSecret,
    Outcome::NotForwarded,
];

fn total(cert: &ClientCertRuntime) -> u64 {
    ALL.iter().map(|o| cert.counted(*o)).sum()
}

/// `off` (the default): the headers are not even taken from the call, nothing is counted, the
/// revocation table is never touched, and the answer is the one a runtime that has never heard of
/// the feature gives (characterization: the whole Welcome is equal).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn in_off_nothing_is_read_counted_or_looked_up_and_the_answer_is_unchanged() {
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Off, Some(SECRET));
    let cases = cases(&rig, &state).await;
    // the baseline: a runtime with no certificate settings at all
    let plain = Arc::new(GrpcRuntimeState::new(
        rig.pool.clone(),
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    ));
    let baseline = admit(&rig, &plain, rig.legacy, &HeaderMap::new()).await;
    assert_eq!(
        baseline.0,
        Some(rig.legacy),
        "the legacy server is admitted on its id"
    );
    // the revocation table is gone: a lookup would fail the call
    rig.db
        .batch_execute("DROP TABLE revoked_agent_certs")
        .await
        .expect("drop the revocation table");
    for case in &cases {
        let metadata = tonic::metadata::MetadataMap::from_headers(case.map.clone());
        assert!(
            state.client_cert_headers(&metadata).is_none(),
            "{}: `off` must not copy the headers of the call",
            case.label
        );
        let answer = admit(&rig, &state, rig.legacy, &case.map).await;
        assert_eq!(answer, baseline, "{}: the answer in `off`", case.label);
    }
    assert_eq!(total(&cert), 0, "nothing is counted in `off`");
}

/// `observe`: every outcome is counted once, on this runtime's own counter, and NO call is refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn in_observe_every_outcome_is_counted_and_no_hello_is_refused() {
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    let cases = cases(&rig, &state).await;
    let baseline = admit(
        &rig,
        &Arc::new(GrpcRuntimeState::new(
            rig.pool.clone(),
            AgentHub::new(),
            None,
            crate::redis_stub::disabled_cache(),
            None,
        )),
        rig.legacy,
        &HeaderMap::new(),
    )
    .await;
    for (done, case) in cases.iter().enumerate() {
        let before = cert.counted(case.outcome);
        let answer = admit(&rig, &state, rig.legacy, &case.map).await;
        assert_eq!(
            answer.0,
            Some(rig.legacy),
            "{}: admitted in `observe`",
            case.label
        );
        assert_eq!(
            answer, baseline,
            "{}: the Welcome is the one of `off`",
            case.label
        );
        assert_eq!(cert.counted(case.outcome), before + 1, "{}", case.label);
        assert_eq!(
            total(&cert),
            done as u64 + 1,
            "{}: only that outcome moved",
            case.label
        );
    }
    for outcome in ALL {
        assert_eq!(cert.counted(outcome), 1, "{outcome:?}");
    }
}

/// `enforce`: only `ok` is admitted; every other outcome gets the uniform refusal of a wrong
/// proof (no word of the cause), and is counted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn in_enforce_only_a_verified_certificate_of_the_server_is_admitted() {
    let rig = rig().await;
    let (state, cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let cases = cases(&rig, &state).await;
    for case in &cases {
        let (server, welcome) = admit(&rig, &state, rig.legacy, &case.map).await;
        if case.outcome == Outcome::Ok {
            assert_eq!(server, Some(rig.legacy), "{}", case.label);
            assert_eq!(welcome.admission, 1, "{}", case.label);
        } else {
            assert_eq!(server, None, "{}: refused", case.label);
            assert_eq!(
                welcome,
                identity_refusal(),
                "{}: the uniform refusal",
                case.label
            );
        }
        assert_eq!(cert.counted(case.outcome), 1, "{}", case.label);
    }
    assert_eq!(total(&cert), ALL.len() as u64);
    // a second certificate of the same server, not revoked, is as good as the first
    let ca = state.ca().await.unwrap();
    let again = mint_agent_cert(&ca, rig.legacy).unwrap();
    let map = headers(Some(SECRET), Some(&traefik_value(&again.cert_pem)));
    assert_eq!(
        admit(&rig, &state, rig.legacy, &map).await.0,
        Some(rig.legacy)
    );
}

/// A revocation lookup that cannot be answered: `enforce` fails closed, `observe` admits and
/// counts nothing (it has no verdict to count).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_revocation_lookup_that_fails_refuses_in_enforce_and_counts_nothing_in_observe() {
    let rig = rig().await;
    let (enforcing, enforce_cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let (observing, observe_cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    let ca = enforcing.ca().await.unwrap();
    let minted = mint_agent_cert(&ca, rig.legacy).unwrap();
    let map = headers(Some(SECRET), Some(&traefik_value(&minted.cert_pem)));
    rig.db
        .batch_execute("DROP TABLE revoked_agent_certs")
        .await
        .unwrap();
    let (server, welcome) = admit(&rig, &enforcing, rig.legacy, &map).await;
    assert_eq!(server, None);
    assert_eq!(welcome, identity_refusal());
    assert_eq!(total(&enforce_cert), 0);
    assert_eq!(
        admit(&rig, &observing, rig.legacy, &map).await.0,
        Some(rig.legacy)
    );
    assert_eq!(total(&observe_cert), 0);
    // a call that fails before the lookup (no certificate) needs no table
    let none = headers(Some(SECRET), None);
    assert_eq!(
        admit(&rig, &observing, rig.legacy, &none).await.0,
        Some(rig.legacy)
    );
    assert_eq!(observe_cert.counted(Outcome::Missing), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_revocation_store_revokes_once_and_compares_serials_without_padding() {
    let rig = rig().await;
    assert!(!is_revoked(&*rig.runtime, "abcdef").await.unwrap());
    assert!(
        revoke(&*rig.runtime, "00ABCDEF", Some(rig.legacy), "lost host")
            .await
            .unwrap()
    );
    assert!(
        is_revoked(&*rig.runtime, "abcdef").await.unwrap(),
        "stored without padding or case"
    );
    assert!(is_revoked(&*rig.runtime, "0ABCDEF").await.unwrap());
    assert!(
        !revoke(&*rig.runtime, "abcdef", None, "second reason")
            .await
            .unwrap(),
        "revoking twice writes nothing"
    );
    let reason: String = rig
        .db
        .query_one(
            "SELECT reason FROM revoked_agent_certs WHERE serial_hex = $1",
            &[&normalize_serial("abcdef")],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(reason, "lost host", "the first reason stays");
    assert!(
        !is_revoked(&*rig.runtime, "abcde").await.unwrap(),
        "a prefix is another serial"
    );
    // the revocation names a serial, not a server: it outlives the server row
    rig.db
        .execute("DELETE FROM servers WHERE id = $1", &[&rig.legacy])
        .await
        .unwrap();
    assert!(is_revoked(&*rig.runtime, "abcdef").await.unwrap());
}

// --- the renewal ----------------------------------------------------------------------------

/// A renewal request as the agent writes it: no bootstrap token, the proof of the enrolment
/// scheme (`identity_mint_v1|server|purpose|nonce|ts`) under `secret_hex`.
fn renewal(server: Uuid, secret_hex: &str) -> grpc::MintCertRequest {
    use hmac::{Hmac, Mac};
    let nonce = Uuid::new_v4().simple().to_string();
    let ts = datetime::unix_now();
    let key = hex::decode(secret_hex).expect("hex");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).expect("key");
    mac.update(
        format!(
            "identity_mint_v1|{server}|{}|{nonce}|{ts}",
            identity_rotation::MINT_PURPOSE
        )
        .as_bytes(),
    );
    grpc::MintCertRequest {
        bootstrap_token: String::new(),
        server_id: server.to_string(),
        identity_hmac_hex: hex::encode(mac.finalize().into_bytes()),
        identity_nonce_hex: nonce,
        identity_timestamp: ts,
    }
}

async fn renew(
    state: &Arc<GrpcRuntimeState>,
    request: &grpc::MintCertRequest,
    map: &HeaderMap,
) -> Result<grpc::MintCertResponse, Status> {
    let metadata = tonic::metadata::MetadataMap::from_headers(map.clone());
    let cert_headers = state.client_cert_headers(&metadata);
    identity_rotation::renew(state, request, None, cert_headers.as_ref()).await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_renewal_is_counted_in_observe_and_needs_the_certificate_only_in_enforce() {
    let rig = rig().await;
    let server = rig.enrolled;
    // the answer of a renewal that proves the wrong secret: what every refusal says
    let (off, off_cert) = runtime_in(&rig, ClientCertMode::Off, None);
    let refusal = renew(&off, &renewal(server, OTHER_SECRET_HEX), &HeaderMap::new())
        .await
        .expect_err("a wrong proof");
    assert_eq!(refusal.code(), Code::Unauthenticated);
    // off: no headers read, nothing counted, the renewal works
    assert!(
        renew(
            &off,
            &renewal(server, ENROLLED_SECRET_HEX),
            &headers(Some(SECRET), None)
        )
        .await
        .is_ok()
    );
    assert_eq!(total(&off_cert), 0);

    let ca = off.ca().await.unwrap();
    let good = mint_agent_cert(&ca, server).unwrap();
    let good_map = headers(Some(SECRET), Some(&traefik_value(&good.cert_pem)));
    let none_map = headers(Some(SECRET), None);
    let (other_pem, _) = leaf(&ca, &Spec::for_server(Uuid::new_v4()));
    let other_map = headers(Some(SECRET), Some(&traefik_value(&other_pem)));

    // observe: all three renew, each is counted
    let (observing, observe_cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    for map in [&none_map, &other_map, &good_map] {
        renew(&observing, &renewal(server, ENROLLED_SECRET_HEX), map)
            .await
            .expect("observe never refuses a renewal");
    }
    assert_eq!(observe_cert.counted(Outcome::Missing), 1);
    assert_eq!(observe_cert.counted(Outcome::WrongServer), 1);
    assert_eq!(observe_cert.counted(Outcome::Ok), 1);
    assert_eq!(total(&observe_cert), 3);

    // enforce: only the verified certificate of this server renews; the refusal is the one of a
    // wrong proof, to the word
    let (enforcing, enforce_cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    for map in [&none_map, &other_map] {
        let err = renew(&enforcing, &renewal(server, ENROLLED_SECRET_HEX), map)
            .await
            .expect_err("refused in enforce");
        assert_eq!(err.code(), refusal.code());
        assert_eq!(err.message(), refusal.message());
    }
    renew(&enforcing, &renewal(server, ENROLLED_SECRET_HEX), &good_map)
        .await
        .expect("the certificate of the server renews it");
    assert_eq!(enforce_cert.counted(Outcome::Ok), 1);
    assert_eq!(total(&enforce_cert), 3);
    // the proof is still checked first: a wrong proof with a good certificate is refused
    assert!(
        renew(&enforcing, &renewal(server, OTHER_SECRET_HEX), &good_map)
            .await
            .is_err()
    );
}

/// The wiring is where the review looks for it (a source check: nothing in a test run would notice
/// a call that skips the check): the Hello and the renewal call the one check after the proof is
/// verified and BEFORE the nonce is remembered, the handler takes the headers only through the
/// state's `off`-aware function, and the check runs nowhere else.
#[test]
fn the_check_is_wired_after_the_proof_and_before_the_nonce_on_both_paths() {
    let src = crate::source_corpus::GRPC_MODES.replace("\r\n", "\n");
    let hello = src
        .split("async fn resolve_admission(")
        .nth(1)
        .and_then(|rest| rest.split("async fn send_welcome(").next())
        .expect("resolve_admission");
    let cert_at = hello
        .find("client_cert_admits(headers, server_id, \"Hello\")")
        .expect("the Hello check");
    assert!(
        hello
            .find("HelloIdentity::Refused(cause) = identity")
            .unwrap()
            < cert_at
    );
    assert!(
        cert_at
            < hello
                .find("replay\n        .admit(")
                .or_else(|| hello.find(".admit("))
                .expect("the replay memory")
    );
    assert!(cert_at < hello.find("server_owner_may_run_agents").unwrap());
    let rotation = crate::source_corpus::grpc_modes_file("grpc_modes/identity_rotation.rs")
        .replace("\r\n", "\n");
    let renew = rotation
        .split("pub(super) async fn renew(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("renew");
    let cert_at = renew
        .find("client_cert_admits(headers, server_id, CALL)")
        .expect("the renewal check");
    assert!(renew.find("check(key, server_id, &hello)").unwrap() < cert_at);
    assert!(cert_at < renew.find("remember_proof(").unwrap());
    // the handler: headers only through the `off`-aware function, once per handler
    assert_eq!(
        src.matches("client_cert_headers(request.metadata())")
            .count(),
        2
    );
    assert_eq!(src.matches("fn client_cert_admits(").count(), 1);
    // (`src` is the whole gRPC module tree since VEZHA-37 G1a, the renewal's file included: the count
    // that was the sum of two files is now one count, the same two calls)
    assert_eq!(
        src.matches(".client_cert_admits(").count(),
        2,
        "the check is called from the Hello and the renewal and nowhere else"
    );
}

/// `off` is the default of every runtime until a process builds it from its environment.
#[tokio::test]
async fn a_runtime_is_off_until_the_process_says_otherwise() {
    let fake = crate::db_fault_harness::FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "client-cert-default")
        .await
        .unwrap();
    let state = GrpcRuntimeState::new(
        pool.clone(),
        AgentHub::new(),
        None,
        crate::redis_stub::disabled_cache(),
        None,
    );
    let metadata = tonic::metadata::MetadataMap::from_headers(headers(Some(SECRET), Some("x")));
    assert!(state.client_cert_headers(&metadata).is_none());
    let observing = state
        .clone()
        .with_client_cert(Arc::new(ClientCertRuntime::new(
            ClientCertConfig::new(ClientCertMode::Observe, Some(SECRET)),
            Default::default(),
        )));
    let copied = observing
        .client_cert_headers(&metadata)
        .expect("observe takes the headers");
    assert!(copied.contains_key(crate::client_cert_header::CERT_HEADER));
    assert!(copied.contains_key(crate::client_cert_header::SECRET_HEADER));
}
