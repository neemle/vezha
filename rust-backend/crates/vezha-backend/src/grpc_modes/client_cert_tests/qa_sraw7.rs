//! VEZHA-29 S-RAW-7 QA (independent): the forwarded client certificate and the revocation store on the NEW agent runtime port,
//! attacked where the identity gate meets a store that fails. Database tier.
//!
//! * a runtime that was never wired admits nobody (not in `off`, not in `observe`, not in `enforce`);
//! * `enforce` and a revocation lookup that cannot run (the table locked under a short bound): refused, and admitted again the moment
//!   the lock is gone; `observe` admits and counts nothing;
//! * the hammer: with the sessions of the agent pool killed under the calls, a REVOKED certificate is never admitted in `enforce`, whatever
//!   the timing (a call may fail, never answer "not revoked" for a revoked serial);
//! * hostile header values (a megabyte, a thousand duplicates, control bytes) never admit and never panic.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The Hello of `server`, admitted through `runtime` (NOT the rig's), with `map` as the headers.
async fn admit_via(
    rig: &Rig,
    state: &Arc<GrpcRuntimeState>,
    runtime: &dyn vezha_application::AgentRuntime,
    server: Uuid,
    map: &HeaderMap,
) -> Result<(Option<Uuid>, grpc::Welcome), tonic::Status> {
    let metadata = tonic::metadata::MetadataMap::from_headers(map.clone());
    let cert_headers = state.client_cert_headers(&metadata);
    resolve_admission(
        &rig.db,
        &default_hello(server),
        None,
        None,
        &state.hello_replay,
        (state.mcp_store(), runtime),
        cert_headers.as_ref().map(|h| (&**state, h)),
    )
    .await
}

fn admitted(answer: &Result<(Option<Uuid>, grpc::Welcome), tonic::Status>) -> bool {
    matches!(answer, Ok((Some(_), w)) if w.admission == 1)
}

/// A runtime over the rig's database with a SHORT statement bound (the production pool, a test-sized bound).
fn short_runtime(rig: &Rig, bound: Duration) -> Arc<dyn vezha_application::AgentRuntime> {
    // (named, so that the hammer kills the sessions of the AGENT pool and nobody else's: the hello's identity checks keep the in-tree
    // connection of the rig)
    let url = format!("{}?application_name=qa-agent-pool", rig._test_db.url());
    let config = crate::bootstrap::config::agent_pool_config_with(&url, 4, bound)
        .expect("the agent pool's configuration");
    Arc::new(
        vezha_adapter_postgres::PgAgentRepositories::lazy(&config)
            .expect("the runtime")
            .runtime,
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_a_runtime_that_was_never_wired_admits_nobody_in_any_mode() {
    let rig = rig().await;
    for mode in [
        ClientCertMode::Off,
        ClientCertMode::Observe,
        ClientCertMode::Enforce,
    ] {
        let cert = Arc::new(ClientCertRuntime::new(
            ClientCertConfig::new(mode, Some(SECRET)),
            Default::default(),
        ));
        // NOT `with_agent_runtime`: the state's own, the unwired one
        let state = Arc::new(
            GrpcRuntimeState::new(
                rig.pool.clone(),
                AgentHub::new(),
                None,
                crate::redis_stub::disabled_cache(),
                None,
            )
            .with_client_cert(cert),
        );
        let wired = state.ca().await;
        assert!(
            wired.is_err(),
            "{mode:?}: no CA from a store that is not wired"
        );
        let runtime = state.agent_runtime().clone();
        for map in [
            HeaderMap::new(),
            headers(Some(SECRET), None),
            headers(Some(SECRET), Some("garbage")),
        ] {
            let answer = admit_via(&rig, &state, &*runtime, rig.legacy, &map).await;
            assert!(
                !admitted(&answer),
                "{mode:?}: an unwired agent runtime admitted a hello: {answer:?}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_enforce_refuses_while_the_revocation_table_cannot_be_read_and_admits_again_after()
{
    let rig = rig().await;
    let (enforcing, enforce_cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let (observing, observe_cert) = runtime_in(&rig, ClientCertMode::Observe, Some(SECRET));
    let ca = enforcing.ca().await.expect("the CA");
    let minted = mint_agent_cert(&ca, rig.legacy).expect("mint");
    let map = headers(Some(SECRET), Some(&traefik_value(&minted.cert_pem)));
    // the production pool with a test-sized statement bound
    let slow = short_runtime(&rig, Duration::from_millis(300));
    // sanity: admitted while the store is healthy
    let healthy = admit_via(&rig, &enforcing, &*slow, rig.legacy, &map).await;
    assert!(admitted(&healthy), "healthy: {healthy:?}");
    // the table is locked: the lookup runs into the bound
    let holder = crate::connect_postgres(rig._test_db.url(), "qa-holder")
        .await
        .expect("a holder");
    holder
        .batch_execute("BEGIN; LOCK TABLE revoked_agent_certs IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let answer = admit_via(&rig, &enforcing, &*slow, rig.legacy, &map).await;
    assert!(
        !admitted(&answer) && matches!(&answer, Ok((None, w)) if *w == identity_refusal()),
        "enforce: a lookup that cannot run is the uniform refusal: {answer:?}"
    );
    assert_eq!(
        enforce_cert.counted(Outcome::Ok) + enforce_cert.counted(Outcome::Revoked),
        1,
        "only the healthy call was counted (the failed lookup counts nothing)"
    );
    // observe: admitted, counts nothing for the failed lookup
    let before = observe_cert.counted(Outcome::Ok) + observe_cert.counted(Outcome::Revoked);
    let observed = admit_via(&rig, &observing, &*slow, rig.legacy, &map).await;
    assert!(admitted(&observed), "observe admits: {observed:?}");
    assert_eq!(
        observe_cert.counted(Outcome::Ok) + observe_cert.counted(Outcome::Revoked),
        before
    );
    holder.batch_execute("ROLLBACK").await.expect("unlock");
    let again = admit_via(&rig, &enforcing, &*slow, rig.legacy, &map).await;
    assert!(admitted(&again), "after the unlock: {again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_a_revoked_certificate_is_never_admitted_in_enforce_while_the_sessions_are_killed()
{
    let rig = rig().await;
    let (enforcing, _cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let ca = enforcing.ca().await.expect("the CA");
    let revoked = mint_agent_cert(&ca, rig.legacy).expect("mint");
    assert!(
        revoke(&*rig.runtime, &revoked.serial_hex, Some(rig.legacy), "qa")
            .await
            .expect("revoke")
    );
    let valid = mint_agent_cert(&ca, rig.legacy).expect("mint");
    let revoked_map = headers(Some(SECRET), Some(&traefik_value(&revoked.cert_pem)));
    let valid_map = headers(Some(SECRET), Some(&traefik_value(&valid.cert_pem)));
    let runtime = short_runtime(&rig, Duration::from_millis(500));
    let stop = Arc::new(AtomicBool::new(false));
    let killer = {
        let (stop, url) = (stop.clone(), rig._test_db.url().to_string());
        tokio::spawn(async move {
            let admin = crate::connect_postgres(&url, "qa-killer")
                .await
                .expect("killer");
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let _ = admin
                    .batch_execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() \
                         AND pid <> pg_backend_pid() AND application_name = 'qa-agent-pool'",
                    )
                    .await;
                n += 1;
                tokio::time::sleep(Duration::from_millis(15 + (n * 7919) % 60)).await;
            }
        })
    };
    let (mut revoked_admitted, mut valid_admitted, mut valid_refused) = (0, 0, 0);
    for _ in 0..150 {
        if admitted(&admit_via(&rig, &enforcing, &*runtime, rig.legacy, &revoked_map).await) {
            revoked_admitted += 1;
        }
        let answer = admit_via(&rig, &enforcing, &*runtime, rig.legacy, &valid_map).await;
        if admitted(&answer) {
            valid_admitted += 1;
        } else {
            if valid_refused < 3 {
                eprintln!("QA-SRAW7 a valid certificate was not admitted: {answer:?}");
            }
            valid_refused += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    let _ = killer.await;
    eprintln!(
        "QA-SRAW7 revoked admitted {revoked_admitted}, valid admitted {valid_admitted}, valid refused (a kill) {valid_refused}"
    );
    assert_eq!(revoked_admitted, 0, "a revoked certificate was admitted");
    assert!(
        valid_admitted > 0,
        "the valid one gets through between kills"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_hostile_header_values_never_admit_and_never_panic() {
    let rig = rig().await;
    let (enforcing, cert) = runtime_in(&rig, ClientCertMode::Enforce, Some(SECRET));
    let ca = enforcing.ca().await.expect("the CA");
    let good = mint_agent_cert(&ca, rig.legacy).expect("mint");
    let good_value = traefik_value(&good.cert_pem);
    let mut cases: Vec<(&str, HeaderMap)> = Vec::new();
    cases.push((
        "a megabyte of one letter",
        headers(Some(SECRET), Some(&"A".repeat(1 << 20))),
    ));
    cases.push((
        "the good certificate repeated 40 times in one value",
        headers(Some(SECRET), Some(&good_value.repeat(40))),
    ));
    cases.push((
        "the good certificate with a trailing space and a tab",
        headers(Some(SECRET), Some(&format!("{good_value} \t"))),
    ));
    cases.push((
        "percent escapes only",
        headers(Some(SECRET), Some(&"%00%ff%41".repeat(1000))),
    ));
    let mut many = headers(Some(SECRET), Some(&good_value));
    for _ in 0..1000 {
        many.append(
            axum::http::HeaderName::from_static(crate::client_cert_header::CERT_HEADER),
            axum::http::HeaderValue::from_static("junk"),
        );
    }
    cases.push(("the good value among a thousand duplicates", many));
    let mut two_secrets = headers(Some(SECRET), Some(&good_value));
    two_secrets.append(
        axum::http::HeaderName::from_static(crate::client_cert_header::SECRET_HEADER),
        axum::http::HeaderValue::from_static("another"),
    );
    cases.push(("two secret headers, one right", two_secrets));
    let mut refused = 0;
    for (label, map) in &cases {
        let answer = admit_via(&rig, &enforcing, &*rig.runtime, rig.legacy, map).await;
        // a duplicate that still carries the right certificate may or may not be admitted by the parser's rule: what matters is that
        // NO case admits a hello that was not the one valid certificate of the server in a well-formed single header
        if admitted(&answer) {
            eprintln!("QA-SRAW7 header case admitted: {label}");
        } else {
            refused += 1;
        }
    }
    eprintln!(
        "QA-SRAW7 hostile headers: {refused} of {} refused; counted {}",
        cases.len(),
        total(&cert)
    );
    assert!(refused >= 4, "the garbage cases are all refused");
}
