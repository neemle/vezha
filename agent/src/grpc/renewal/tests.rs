//! The renewal exchange against a small model of the backend (VEZHA-178 / VEZHA-181): the model
//! holds the current and the pending secret exactly as `grpc_modes/identity_rotation.rs` does, and
//! can lose the answer of either call AFTER applying it. The property every test ends on: the agent
//! can still authenticate (the secret it signs its Hello with is the server's current secret or
//! its pending one), whatever was lost.

use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use tonic::{Code, Status};

use super::*;

const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";
const NOW: i64 = 1_800_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The proof of an ENROLMENT call, computed here from the documented format and not by the
/// agent's own function.
fn mac(secret: &[u8], server: &str, purpose: &str, nonce: &str, ts: i64) -> String {
    prefixed_mac("identity_mint_v1", secret, server, purpose, nonce, ts)
}

/// The proof of a HELLO over the same fields (the other prefix).
fn hello_mac(secret: &[u8], server: &str, session: &str, nonce: &str, ts: i64) -> String {
    prefixed_mac("identity_v1", secret, server, session, nonce, ts)
}

fn prefixed_mac(
    prefix: &str,
    secret: &[u8],
    server: &str,
    purpose: &str,
    nonce: &str,
    ts: i64,
) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    m.update(format!("{prefix}|{server}|{purpose}|{nonce}|{ts}").as_bytes());
    hex(&m.finalize().into_bytes())
}

#[derive(Default)]
struct Model {
    current: Vec<u8>,
    pending: Option<Vec<u8>>,
    next_secret: u8,
    seen_nonces: Vec<String>,
    mint_requests: Vec<MintCertRequest>,
    ack_requests: Vec<AcknowledgeIdentityRotationRequest>,
    mint_calls: u32,
    ack_calls: u32,
    /// the effect is applied, then the answer is lost
    lose_mint_answer: bool,
    lose_ack_answer: bool,
    /// the call fails before any effect
    mint_unreachable: bool,
    ack_unreachable: bool,
    /// the server refuses every enrolment call with the one `Unauthenticated` answer BEFORE any
    /// effect (a throttled peer, a clock that is off, a replay: the backend answers all alike)
    refuse_enrolment: bool,
    /// Hellos the model has seen, as (the secret it was signed with, admitted)
    hellos: Vec<(Vec<u8>, bool)>,
}

#[derive(Clone, Default)]
struct FakeBackend(Arc<Mutex<Model>>);

impl FakeBackend {
    fn with(current: &[u8]) -> Self {
        let backend = Self::default();
        backend.0.lock().unwrap().current = current.to_vec();
        backend
    }

    fn model(&self) -> std::sync::MutexGuard<'_, Model> {
        self.0.lock().unwrap()
    }

    /// Whether a Hello signed with `secret` is admitted now (a pending secret that signs a Hello
    /// is promoted, as the backend does).
    fn hello_admitted(&self, secret: &[u8]) -> bool {
        let mut m = self.model();
        let admitted = if m.current == secret {
            true
        } else if m.pending.as_deref() == Some(secret) {
            m.current = secret.to_vec();
            m.pending = None;
            true
        } else {
            false
        };
        m.hellos.push((secret.to_vec(), admitted));
        admitted
    }

    /// One connection attempt the way `run_stream` makes it: the Hello is signed with the secret
    /// the plan says (the current one on disk, or the pending one), the server's identity refusal
    /// is `IdentityRefused`, and an admission with the pending secret is noted on disk.
    fn connect(
        &self,
        dir: &tempfile::TempDir,
        secret: HelloSecret,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let bytes = match &secret {
            HelloSecret::Current => local_current(dir),
            HelloSecret::Pending(bytes) => bytes.clone(),
        };
        if !self.hello_admitted(&bytes) {
            return Err(Box::new(IdentityRefused));
        }
        if matches!(secret, HelloSecret::Pending(_)) {
            note_admitted_with_pending(dir.path());
        }
        Ok(())
    }

    fn verify(
        m: &mut Model,
        key: &[u8],
        purpose: &str,
        server: &str,
        hmac: &str,
        nonce: &str,
        ts: i64,
    ) -> bool {
        if server != SERVER || ts.abs_diff(NOW) > 120 || m.seen_nonces.iter().any(|n| n == nonce) {
            return false;
        }
        let ok = mac(key, server, purpose, nonce, ts) == hmac;
        if ok {
            m.seen_nonces.push(nonce.to_string());
        }
        ok
    }
}

fn certificate(secret: &[u8]) -> MintCertResponse {
    MintCertResponse {
        client_cert_pem: b"CERT".to_vec(),
        client_key_pem: b"KEY".to_vec(),
        ca_chain_pem: b"CA".to_vec(),
        not_before: Some(prost_types::Timestamp {
            seconds: NOW,
            nanos: 0,
        }),
        not_after: Some(prost_types::Timestamp {
            seconds: NOW + 30 * 86_400,
            nanos: 0,
        }),
        serial: "0a1b2c".to_string(),
        identity_secret_hex: hex(secret),
        identity_secret_pending: true,
        identity_pending_expires_at: Some(prost_types::Timestamp {
            seconds: NOW + 86_400,
            nanos: 0,
        }),
    }
}

impl RenewalApi for FakeBackend {
    async fn mint_cert(&self, request: MintCertRequest) -> Result<MintCertResponse, Status> {
        let mut m = self.model();
        m.mint_calls += 1;
        m.mint_requests.push(request.clone());
        if m.mint_unreachable {
            return Err(Status::unavailable("connection refused"));
        }
        if m.refuse_enrolment {
            return Err(Status::unauthenticated(
                "[0x000C001A] identity verification failed",
            ));
        }
        let key = m.current.clone();
        if !request.bootstrap_token.is_empty()
            || !Self::verify(
                &mut m,
                &key,
                MINT_PURPOSE,
                &request.server_id,
                &request.identity_hmac_hex,
                &request.identity_nonce_hex,
                request.identity_timestamp,
            )
        {
            return Err(Status::unauthenticated(
                "[0x000C001A] identity verification failed",
            ));
        }
        let pending = match m.pending.clone() {
            Some(p) => p,
            None => {
                m.next_secret += 1;
                let p = vec![m.next_secret; 32];
                m.pending = Some(p.clone());
                p
            }
        };
        if m.lose_mint_answer {
            m.lose_mint_answer = false;
            return Err(Status::deadline_exceeded("the answer never arrived"));
        }
        Ok(certificate(&pending))
    }

    async fn acknowledge(
        &self,
        request: AcknowledgeIdentityRotationRequest,
    ) -> Result<AcknowledgeIdentityRotationResponse, Status> {
        let mut m = self.model();
        m.ack_calls += 1;
        m.ack_requests.push(request.clone());
        if m.ack_unreachable {
            return Err(Status::unavailable("connection refused"));
        }
        if m.refuse_enrolment {
            return Err(Status::unauthenticated(
                "[0x000C001A] identity verification failed",
            ));
        }
        let refusal = || Status::unauthenticated("[0x000C001A] identity verification failed");
        let (hmac, nonce, ts) = (
            request.identity_hmac_hex.clone(),
            request.identity_nonce_hex.clone(),
            request.identity_timestamp,
        );
        match m.pending.clone() {
            Some(p) => {
                if !Self::verify(
                    &mut m,
                    &p,
                    ACK_PURPOSE,
                    &request.server_id,
                    &hmac,
                    &nonce,
                    ts,
                ) {
                    return Err(refusal());
                }
                m.current = p;
                m.pending = None;
            }
            None => {
                let key = m.current.clone();
                if !Self::verify(
                    &mut m,
                    &key,
                    ACK_PURPOSE,
                    &request.server_id,
                    &hmac,
                    &nonce,
                    ts,
                ) {
                    return Err(refusal());
                }
            }
        }
        if m.lose_ack_answer {
            m.lose_ack_answer = false;
            return Err(Status::deadline_exceeded("the answer never arrived"));
        }
        Ok(AcknowledgeIdentityRotationResponse { promoted: true })
    }
}

fn agent_dir(secret: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("identity.secret"), hex(secret)).unwrap();
    dir
}

fn local_current(dir: &tempfile::TempDir) -> Vec<u8> {
    crate::tls::load_identity_secret_from(dir.path()).expect("a current secret")
}

fn local_pending(dir: &tempfile::TempDir) -> Option<Vec<u8>> {
    crate::tls::load_pending_identity_secret_from(dir.path())
}

/// A pending secret on disk, with its expiry, in the format the agent writes.
fn write_pending(dir: &tempfile::TempDir, secret: &[u8], expires_at: i64) {
    std::fs::write(
        dir.path().join("identity.pending"),
        format!("{}\n{expires_at}\n", hex(secret)),
    )
    .unwrap();
}

const S1: [u8; 32] = [0xA1; 32];

#[tokio::test]
async fn a_renewal_stores_the_certificate_acknowledges_and_ends_with_the_new_secret_current() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);

    renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect("renewal");

    // the new secret is the current one on both sides, nothing is pending, the old one is retired
    let new = vec![1u8; 32];
    assert_eq!(local_current(&dir), new);
    assert_eq!(local_pending(&dir), None);
    let m = backend.model();
    assert_eq!(m.current, new);
    assert_eq!(m.pending, None);
    drop(m);
    assert!(
        !backend.hello_admitted(&S1),
        "the old secret is retired after the promotion"
    );
    assert!(backend.hello_admitted(&new));
    // the certificate was stored, with its expiry
    assert_eq!(
        std::fs::read(dir.path().join("client.crt")).unwrap(),
        b"CERT"
    );
    assert_eq!(
        std::fs::read(dir.path().join("client.key")).unwrap(),
        b"KEY"
    );
    assert_eq!(std::fs::read(dir.path().join("ca.crt")).unwrap(), b"CA");
    let meta = crate::tls::load_cert_meta_from(dir.path()).unwrap();
    assert_eq!(meta.not_after_seconds, NOW + 30 * 86_400);
}

#[tokio::test]
async fn a_lost_mint_answer_changes_nothing_and_the_retry_converges() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().lose_mint_answer = true;

    let err = renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect_err("the answer is lost");
    assert!(
        matches!(err, RenewalError::Server(Code::DeadlineExceeded, _)),
        "{err}"
    );
    // the agent wrote nothing: still the old secret, no pending, no new certificate
    assert_eq!(local_current(&dir), S1);
    assert_eq!(local_pending(&dir), None);
    assert!(!dir.path().join("client.crt").exists());
    // the server staged a pending secret, and the OLD secret is still the one that authenticates
    assert_eq!(backend.model().pending, Some(vec![1u8; 32]));
    assert!(
        backend.hello_admitted(&local_current(&dir)),
        "never locked out"
    );

    // the retry is answered with the SAME pending secret and completes
    renew(&backend, dir.path(), SERVER, NOW + 5)
        .await
        .expect("retry");
    assert_eq!(local_current(&dir), vec![1u8; 32]);
    assert_eq!(
        backend.model().next_secret,
        1,
        "one pending secret, issued once"
    );
    assert!(backend.hello_admitted(&local_current(&dir)));
}

#[tokio::test]
async fn a_lost_acknowledgement_is_resolved_by_the_next_attempt_and_never_locks_the_agent_out() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().lose_ack_answer = true;

    // the certificate IS renewed; the failed acknowledgement does not fail the renewal
    renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect("renewal");
    // the server promoted (it applied the call), the agent has not heard: pending stays on disk
    assert_eq!(local_current(&dir), S1);
    assert_eq!(local_pending(&dir), Some(vec![1u8; 32]));
    assert_eq!(backend.model().current, vec![1u8; 32]);

    // the next connection attempt resolves it BEFORE the Hello: the proof made with the new secret
    // is the server's current secret, answered `promoted` again (idempotent)
    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 5)
        .await
        .expect("the retried acknowledgement");
    assert_eq!(outcome, AckOutcome::Promoted);
    assert_eq!(local_current(&dir), vec![1u8; 32]);
    assert_eq!(local_pending(&dir), None);
    assert!(backend.hello_admitted(&local_current(&dir)));
}

#[tokio::test]
async fn an_acknowledgement_that_cannot_reach_the_server_keeps_the_pending_secret_for_the_retry() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().ack_unreachable = true;
    renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect("renewal");
    assert_eq!(local_pending(&dir), Some(vec![1u8; 32]));
    assert_eq!(local_current(&dir), S1);
    // the server did not promote: the old secret still authenticates
    assert!(backend.hello_admitted(&S1));

    let err = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 5)
        .await
        .expect_err("still unreachable");
    assert!(matches!(err, RenewalError::Server(Code::Unavailable, _)));
    assert_eq!(
        local_pending(&dir),
        Some(vec![1u8; 32]),
        "kept for the next attempt"
    );

    backend.model().ack_unreachable = false;
    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 10)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Promoted);
    assert_eq!(local_current(&dir), vec![1u8; 32]);
}

/// VEZHA-178 TL F1: `Unauthenticated` is the answer of EVERY refusal (a throttle, a clock that is
/// off, a replay, and a secret the server does not know alike), so it never deletes the pending
/// secret. VEZHA-178 TL re-review: neither does the expiry (the server's, plus the grace): past it
/// the secret is no longer acknowledged (no call to the server) but stays on disk until a Hello
/// with the current secret is admitted. (Was `a_refusal_never_deletes_the_pending_secret_only_its_
/// expiry_does`.)
#[tokio::test]
async fn a_refusal_never_deletes_the_pending_secret_and_neither_does_its_expiry() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().ack_unreachable = true;
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    backend.model().ack_unreachable = false;
    let expires = NOW + 86_400;
    assert_eq!(
        crate::tls::load_pending_identity_from(dir.path())
            .unwrap()
            .expires_at,
        expires,
        "the server's expiry is stored beside the secret"
    );

    // the server refuses (the one answer of every refusal): the secret stays, at every moment up
    // to the end of the grace
    backend.model().refuse_enrolment = true;
    for at in [
        NOW + 60,
        expires - 1,
        expires,
        expires + crate::tls::PENDING_FORGET_GRACE_SECS,
    ] {
        let err = acknowledge_pending(&backend, dir.path(), SERVER, at)
            .await
            .expect_err("refused");
        assert!(matches!(
            err,
            RenewalError::Server(Code::Unauthenticated, _)
        ));
        assert_eq!(local_pending(&dir), Some(vec![1u8; 32]), "kept at {at}");
    }
    // past the expiry and the grace the secret is no longer acknowledged (no call to the server)
    // but it is NOT deleted: only an admitted Hello with the current secret deletes it
    let calls = backend.model().ack_calls;
    let past = expires + crate::tls::PENDING_FORGET_GRACE_SECS + 1;
    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, past)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Expired);
    assert_eq!(backend.model().ack_calls, calls, "no call was made");
    assert_eq!(
        local_pending(&dir),
        Some(vec![1u8; 32]),
        "the expiry alone deletes nothing"
    );
    // the Hello with the current secret is admitted (the server never promoted): now it goes
    assert!(backend.hello_admitted(&local_current(&dir)));
    note_admitted_with_current(dir.path(), past);
    assert_eq!(local_pending(&dir), None);
    assert_eq!(
        local_current(&dir),
        S1,
        "the current secret was never touched"
    );
    // and the next renewal starts clean
    backend.model().refuse_enrolment = false;
    backend.model().pending = None;
    renew(&backend, dir.path(), SERVER, NOW + 100)
        .await
        .unwrap();
    assert_eq!(local_current(&dir), vec![2u8; 32]);
}

/// THE LOCKOUT OF THE TL REVIEW (F1): the acknowledgement was applied (the server promoted the new
/// secret), its answer was lost, and every retry is refused by the throttle. The agent's current
/// secret on disk is the retired one, so its Hello is refused: it must still authenticate, with the
/// pending secret it kept, and end with the new secret current on both sides.
#[tokio::test]
async fn ack_applied_answer_lost_and_the_retry_refused_the_hello_fallback_authenticates() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().lose_ack_answer = true;
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    let new = vec![1u8; 32];
    assert_eq!(backend.model().current, new, "the server promoted");
    assert_eq!(local_current(&dir), S1, "the agent has not heard");

    // the retry is refused (throttle / skew / replay: the one answer), the pending secret stays
    backend.model().refuse_enrolment = true;
    acknowledge_pending(&backend, dir.path(), SERVER, NOW + 5)
        .await
        .expect_err("refused");
    assert_eq!(local_pending(&dir), Some(new.clone()));

    // the Hello with the retired secret is refused; the fallback signs with the pending one
    let mut attempts = 0;
    with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .expect("the agent authenticates");
    assert_eq!(
        attempts, 2,
        "the current secret first, then the pending one"
    );
    assert_eq!(
        backend.model().hellos,
        vec![(S1.to_vec(), false), (new.clone(), true)]
    );
    // the new secret is the current one here too, nothing pending
    assert_eq!(local_current(&dir), new);
    assert_eq!(local_pending(&dir), None);
    // and the next connection needs no fallback
    let mut attempts = 0;
    with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .unwrap();
    assert_eq!(attempts, 1);
}

/// The same lockout with the enrolment endpoint not reachable at all after the promotion whose
/// answer was lost (the Hello goes to the ingress, a different endpoint).
#[tokio::test]
async fn promotion_with_a_lost_answer_and_the_enrolment_endpoint_down_the_hello_fallback_authenticates(
) {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().lose_ack_answer = true;
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    {
        let mut m = backend.model();
        m.mint_unreachable = true;
        m.ack_unreachable = true;
    }
    let err = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 5)
        .await
        .expect_err("unreachable");
    assert!(matches!(err, RenewalError::Server(Code::Unavailable, _)));
    assert_eq!(local_pending(&dir), Some(vec![1u8; 32]));

    with_pending_fallback(dir.path(), |secret| {
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .expect("the agent authenticates through the Hello");
    assert_eq!(local_current(&dir), vec![1u8; 32]);
    assert_eq!(local_pending(&dir), None);
}

/// The fallback is for a Hello refused for IDENTITY only, and only when there is a pending secret
/// (also an EXPIRED one, VEZHA-178 TL re-review: the server refuses it harmlessly when it never
/// promoted it): another failure is returned as it is, a refusal with nothing pending makes no
/// second attempt. (Was `..._with_an_unexpired_pending_secret_only`.)
#[tokio::test]
async fn the_hello_fallback_is_for_an_identity_refusal_with_a_pending_secret_only() {
    let backend = FakeBackend::with(&[0x77; 32]);
    let dir = agent_dir(&S1);

    // nothing pending: one attempt, the refusal is returned
    let mut attempts = 0;
    let err = with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .expect_err("refused");
    assert!(err.is::<IdentityRefused>());
    assert_eq!(attempts, 1);

    // an EXPIRED pending secret is offered once all the same; the server never promoted it and
    // refuses it, harmlessly: the file stays (nothing but an admitted current Hello deletes it)
    write_pending(&dir, &[0x88; 32], NOW - 1_000_000);
    let mut attempts = 0;
    let err = with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .expect_err("refused");
    assert!(err.is::<IdentityRefused>());
    assert_eq!(
        attempts, 2,
        "the current secret, then the expired pending one"
    );
    assert_eq!(local_pending(&dir), Some(vec![0x88; 32]));
    assert_eq!(local_current(&dir), S1);

    // a failure that is not an identity refusal (the network) is returned as it is, no second try
    write_pending(&dir, &[0x88; 32], NOW + 100);
    let mut attempts = 0;
    let err = with_pending_fallback(dir.path(), |_secret| {
        attempts += 1;
        async move { Err::<(), Box<dyn std::error::Error>>("connection reset".into()) }
    })
    .await
    .expect_err("a network failure");
    assert_eq!(err.to_string(), "connection reset");
    assert_eq!(attempts, 1);

    // an admitted first attempt leaves the pending secret alone (the server never promoted it)
    let backend = FakeBackend::with(&S1);
    let mut attempts = 0;
    with_pending_fallback(dir.path(), |secret| {
        attempts += 1;
        let result = backend.connect(&dir, secret);
        async move { result }
    })
    .await
    .unwrap();
    assert_eq!(attempts, 1);
    assert_eq!(local_pending(&dir), Some(vec![0x88; 32]));
    assert_eq!(local_current(&dir), S1);
}

/// What the TL review asked the model to cover, in one place: whatever single message of the
/// exchange is lost AFTER it was applied, and whatever the retries then meet (the one refusal, the
/// endpoint down), the agent authenticates on its next connection attempt.
#[tokio::test]
async fn whatever_is_lost_and_whatever_the_retries_meet_the_agent_still_authenticates() {
    for lose_mint in [false, true] {
        for lose_ack in [false, true] {
            for later in ["nothing", "refused", "unreachable"] {
                let backend = FakeBackend::with(&S1);
                let dir = agent_dir(&S1);
                {
                    let mut m = backend.model();
                    m.lose_mint_answer = lose_mint;
                    m.lose_ack_answer = lose_ack;
                }
                let first = renew(&backend, dir.path(), SERVER, NOW).await;
                assert_eq!(first.is_err(), lose_mint);
                match later {
                    "refused" => backend.model().refuse_enrolment = true,
                    "unreachable" => {
                        let mut m = backend.model();
                        m.mint_unreachable = true;
                        m.ack_unreachable = true;
                    }
                    _ => {}
                }
                let _ = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 5).await;
                with_pending_fallback(dir.path(), |secret| {
                    let result = backend.connect(&dir, secret);
                    async move { result }
                })
                .await
                .unwrap_or_else(|e| {
                    panic!("locked out (lose_mint {lose_mint}, lose_ack {lose_ack}, {later}): {e}")
                });
                // the secret the agent signs with next time is the server's current one
                assert!(
                    backend.hello_admitted(&local_current(&dir)),
                    "lose_mint {lose_mint}, lose_ack {lose_ack}, {later}"
                );
            }
        }
    }
}

#[test]
fn the_pending_file_holds_the_secret_and_the_expiry_in_one_atomic_write() {
    let dir = tempfile::tempdir().unwrap();
    // the server's expiry is stored
    let answer = certificate(&[1u8; 32]);
    crate::tls::store_credentials_in(dir.path(), SERVER, &answer).unwrap();
    let pending = crate::tls::load_pending_identity_from(dir.path()).unwrap();
    assert_eq!(pending.secret, vec![1u8; 32]);
    assert_eq!(pending.expires_at, NOW + 86_400);
    // an answer with no expiry gets the default lifetime from the clock of the agent
    let mut no_expiry = certificate(&[2u8; 32]);
    no_expiry.identity_pending_expires_at = None;
    let before = crate::clock::unix_now();
    crate::tls::store_credentials_in(dir.path(), SERVER, &no_expiry).unwrap();
    let pending = crate::tls::load_pending_identity_from(dir.path()).unwrap();
    assert!(
        (before + 86_400..=before + 86_400 + 60).contains(&pending.expires_at),
        "{}",
        pending.expires_at
    );
    // a file without an expiry (the first format) is given its modification time plus a day
    std::fs::write(dir.path().join("identity.pending"), hex(&[3u8; 32])).unwrap();
    let pending = crate::tls::load_pending_identity_from(dir.path()).unwrap();
    assert!(
        (before + 86_400 - 5..=before + 86_400 + 60).contains(&pending.expires_at),
        "{}",
        pending.expires_at
    );
    // forgettable only after expiry + grace
    let p = crate::tls::PendingIdentity {
        secret: vec![1],
        expires_at: 1_000,
    };
    assert!(!p.forgettable_at(1_000 + crate::tls::PENDING_FORGET_GRACE_SECS));
    assert!(p.forgettable_at(1_001 + crate::tls::PENDING_FORGET_GRACE_SECS));
    // promotion keeps only the secret
    let dir = agent_dir(&S1);
    write_pending(&dir, &[4u8; 32], NOW + 1);
    crate::tls::promote_pending_in(dir.path()).unwrap();
    assert_eq!(local_current(&dir), vec![4u8; 32]);
    assert_eq!(local_pending(&dir), None);
}

#[test]
fn the_acknowledgement_is_retried_after_five_minutes_not_at_every_reconnect() {
    let start = Instant::now();
    let mut backoff = Backoff::with_delay(RETRY_ACK_AFTER_FAILURE);
    assert!(backoff.allows(start));
    backoff.failed(start);
    assert!(!backoff.allows(start + Duration::from_secs(5)));
    assert!(backoff.allows(start + RETRY_ACK_AFTER_FAILURE));
    assert!(RETRY_ACK_AFTER_FAILURE < RETRY_AFTER_FAILURE);
}

#[tokio::test]
async fn the_proof_is_the_hello_scheme_with_a_purpose_label_and_a_fresh_nonce_every_time() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    let new = vec![1u8; 32];
    renew(&backend, dir.path(), SERVER, NOW + 1).await.unwrap();

    let m = backend.model();
    assert_eq!(m.mint_requests.len(), 2);
    let first = &m.mint_requests[0];
    assert_eq!(
        first.bootstrap_token, "",
        "no token of the agent's own making"
    );
    assert_eq!(first.server_id, SERVER);
    assert_eq!(first.identity_timestamp, NOW);
    assert_eq!(first.identity_nonce_hex.len(), 32);
    // independent computation of the documented format, keyed with the secret that was current
    assert_eq!(
        first.identity_hmac_hex,
        mac(&S1, SERVER, "mint_cert_v1", &first.identity_nonce_hex, NOW)
    );
    // the second renewal is keyed with the NEW current secret (the first was promoted)
    let second = &m.mint_requests[1];
    assert_eq!(
        second.identity_hmac_hex,
        mac(
            &new,
            SERVER,
            "mint_cert_v1",
            &second.identity_nonce_hex,
            NOW + 1
        )
    );
    assert_ne!(first.identity_nonce_hex, second.identity_nonce_hex);
    // the acknowledgement is keyed with the PENDING secret and carries its own label
    let ack = &m.ack_requests[0];
    assert_eq!(ack.server_id, SERVER);
    assert_eq!(
        ack.identity_hmac_hex,
        mac(&new, SERVER, "mint_ack_v1", &ack.identity_nonce_hex, NOW)
    );
    assert_ne!(
        ack.identity_hmac_hex,
        mac(&new, SERVER, "mint_cert_v1", &ack.identity_nonce_hex, NOW),
        "a proof for one call is no proof for the other"
    );
    // VEZHA-178 TL F4: an enrolment proof is not a Hello's proof over the same fields, and a
    // Hello's proof is not an enrolment proof
    for request in &m.mint_requests {
        assert_ne!(
            request.identity_hmac_hex,
            hello_mac(
                &S1,
                SERVER,
                "mint_cert_v1",
                &request.identity_nonce_hex,
                request.identity_timestamp
            ),
            "the renewal's payload has its own prefix"
        );
    }
    assert_ne!(
        ack.identity_hmac_hex,
        hello_mac(&new, SERVER, "mint_ack_v1", &ack.identity_nonce_hex, NOW)
    );
    // and the Hello's own signer still signs the Hello's payload (`identity_v1|...`)
    let (hmac, nonce, ts) =
        crate::grpc::stream::sign_hello_with_secret(&S1, SERVER, "a-session", NOW);
    assert_eq!(hmac, hello_mac(&S1, SERVER, "a-session", &nonce, ts));
    assert_ne!(hmac, mac(&S1, SERVER, "a-session", &nonce, ts));
}

#[tokio::test]
async fn an_agent_with_no_identity_secret_does_not_invent_a_token_and_writes_nothing() {
    let backend = FakeBackend::with(&S1);
    let dir = tempfile::tempdir().unwrap();

    let err = renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect_err("legacy agent");
    assert!(matches!(err, RenewalError::NoIdentitySecret));
    assert!(err.to_string().contains("reconnect OTP"), "{err}");
    assert_eq!(
        backend.model().mint_calls,
        0,
        "no call is made with a made-up token"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_wrong_secret_is_refused_and_leaves_the_agent_as_it_was() {
    // the server holds a different secret than the agent (the agent's file is stale)
    let backend = FakeBackend::with(&[0x77; 32]);
    let dir = agent_dir(&S1);
    let err = renew(&backend, dir.path(), SERVER, NOW)
        .await
        .expect_err("refused");
    assert!(matches!(
        err,
        RenewalError::Server(Code::Unauthenticated, _)
    ));
    assert_eq!(local_current(&dir), S1);
    assert_eq!(local_pending(&dir), None);
    assert!(!dir.path().join("client.crt").exists());
}

#[tokio::test]
async fn a_crash_between_the_secret_swap_and_the_pending_removal_is_finished_by_the_next_attempt() {
    // after the swap both files hold the new secret, and the server already promoted it
    let backend = FakeBackend::with(&[0x55; 32]);
    let dir = agent_dir(&[0x55; 32]);
    write_pending(&dir, &[0x55; 32], NOW + 86_400);

    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, NOW)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Promoted);
    assert_eq!(local_current(&dir), vec![0x55; 32]);
    assert_eq!(local_pending(&dir), None);
}

#[test]
fn an_atomic_write_leaves_the_old_content_until_the_rename_and_ignores_a_leftover_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.secret");
    std::fs::write(&path, "old").unwrap();
    // a crash during an earlier write left a torn temporary file
    std::fs::write(dir.path().join("identity.secret.tmp"), "to").unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "old",
        "readers never see the torn file"
    );

    crate::tls::write_atomic(&path, b"new-content").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new-content");
    assert!(
        !dir.path().join("identity.secret.tmp").exists(),
        "the temporary file was renamed away"
    );
}

#[cfg(unix)]
#[test]
fn the_secret_files_are_private_from_the_first_byte() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.pending");
    crate::tls::write_atomic(&path, b"secret").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_renewal_answer_never_overwrites_the_current_secret_and_an_enrolment_answer_clears_a_pending_one(
) {
    let dir = agent_dir(&S1);
    let renewal = certificate(&[1u8; 32]);
    crate::tls::store_credentials_in(dir.path(), SERVER, &renewal).unwrap();
    assert_eq!(
        local_current(&dir),
        S1,
        "the current secret is untouched by a pending answer"
    );
    assert_eq!(local_pending(&dir), Some(vec![1u8; 32]));

    let mut enrolment = certificate(&[9u8; 32]);
    enrolment.identity_secret_pending = false;
    crate::tls::store_credentials_in(dir.path(), SERVER, &enrolment).unwrap();
    assert_eq!(
        local_current(&dir),
        vec![9u8; 32],
        "an enrolment's secret is current at once"
    );
    assert_eq!(
        local_pending(&dir),
        None,
        "and a pending one of an earlier enrolment is void"
    );
}

#[test]
fn a_failed_renewal_is_not_tried_again_for_fifteen_minutes() {
    let start = Instant::now();
    let mut backoff = Backoff::new();
    assert!(backoff.allows(start));
    backoff.failed(start);
    assert!(!backoff.allows(start + Duration::from_secs(5)));
    assert!(!backoff.allows(start + RETRY_AFTER_FAILURE - Duration::from_secs(1)));
    assert!(backoff.allows(start + RETRY_AFTER_FAILURE));
    backoff.succeeded();
    assert!(backoff.allows(start));
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

static LOG: std::sync::OnceLock<Sink> = std::sync::OnceLock::new();

/// The process-wide capture of every INFO-and-above line of the test process. A capture scoped to
/// the thread (`set_default`) loses events when other tests reach the same call site at the same
/// time (the call site's cached interest is decided against the subscribers that exist at that
/// moment; the flake class found by VEZHA-165), so the capture is global and a test reads
/// the whole buffer: a secret, proof or nonce of ANY test must be absent from it.
fn captured_log() -> &'static Sink {
    LOG.get_or_init(|| {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        // (the other tests of the agent only scope a subscriber to their thread, which wins there)
        let _ = tracing::subscriber::set_global_default(subscriber);
        sink
    })
}

/// Installs the process-wide capture above (once). The ONE global subscriber of the test process: a
/// test elsewhere that captures its own log on its thread calls this first, so that no call site is
/// cached as disabled (the flake class above), and never installs a global of its own, which would
/// take the place of this capture and leave the test below with an empty log.
pub(crate) fn install_global_capture() {
    let _ = captured_log();
}

#[tokio::test]
async fn no_secret_proof_or_nonce_reaches_a_log_line_on_any_path() {
    let sink = captured_log();

    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    // a lost answer, a lost acknowledgement, the retry, a refusal, a discard
    backend.model().lose_mint_answer = true;
    let _ = renew(&backend, dir.path(), SERVER, NOW).await;
    backend.model().lose_ack_answer = true;
    let _ = renew(&backend, dir.path(), SERVER, NOW + 1).await;
    let _ = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 2).await;
    let _ = renew(&FakeBackend::with(&[0x02; 32]), dir.path(), SERVER, NOW + 3).await;
    write_pending(&dir, &[0x33; 32], NOW + 86_400);
    let _ = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 4).await;

    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("Certificate renewed successfully"),
        "the paths log: {log}"
    );
    let m = backend.model();
    let mut needles: Vec<String> = vec![hex(&S1), hex(&[1u8; 32]), hex(&[0x33; 32])];
    for r in &m.mint_requests {
        needles.push(r.identity_hmac_hex.clone());
        needles.push(r.identity_nonce_hex.clone());
    }
    for r in &m.ack_requests {
        needles.push(r.identity_hmac_hex.clone());
        needles.push(r.identity_nonce_hex.clone());
    }
    for needle in needles {
        assert!(
            !log.contains(&needle),
            "a secret, proof or nonce is in the log: {needle}"
        );
    }
}

mod rereview_tests;
