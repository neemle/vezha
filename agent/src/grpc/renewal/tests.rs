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

/// The proof, computed here from the documented format and not by the agent's own function.
fn mac(secret: &[u8], server: &str, purpose: &str, nonce: &str, ts: i64) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    m.update(format!("identity_v1|{server}|{purpose}|{nonce}|{ts}").as_bytes());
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
        if m.current == secret {
            return true;
        }
        if m.pending.as_deref() == Some(secret) {
            m.current = secret.to_vec();
            m.pending = None;
            return true;
        }
        false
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

#[tokio::test]
async fn a_pending_secret_the_server_no_longer_knows_is_dropped_and_the_current_one_stands() {
    let backend = FakeBackend::with(&S1);
    let dir = agent_dir(&S1);
    backend.model().ack_unreachable = true;
    renew(&backend, dir.path(), SERVER, NOW).await.unwrap();
    backend.model().ack_unreachable = false;
    // 24 h pass: the server expired the pending secret
    backend.model().pending = None;

    let outcome = acknowledge_pending(&backend, dir.path(), SERVER, NOW + 60)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Discarded);
    assert_eq!(local_pending(&dir), None);
    assert_eq!(
        local_current(&dir),
        S1,
        "the current secret was never touched"
    );
    assert!(backend.hello_admitted(&S1));
    // and the next renewal starts clean
    renew(&backend, dir.path(), SERVER, NOW + 120)
        .await
        .unwrap();
    assert_eq!(local_current(&dir), vec![2u8; 32]);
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
    std::fs::write(dir.path().join("identity.pending"), hex(&[0x55; 32])).unwrap();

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
    std::fs::write(dir.path().join("identity.pending"), hex(&[0x33; 32])).unwrap();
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
