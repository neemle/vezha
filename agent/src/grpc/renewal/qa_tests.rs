//! VEZHA-178 / VEZHA-181, INDEPENDENT QA (branch run5-identity-qa): agent-side tests added after
//! mutating `renewal.rs` and `tls/mod.rs` (rust-backend/TESTING.md `## VEZHA-178 / VEZHA-181 QA
//! (independent)`). The fake endpoint here is scripted (it answers what the test says, in order)
//! and independent of the model of `tests.rs`.

use std::collections::VecDeque;
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use tonic::{Code, Status};

use super::*;

const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";
const NOW: i64 = 1_800_000_000;
const S1: [u8; 32] = [0xA1; 32];
const S2: [u8; 32] = [0xB2; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac(secret: &[u8], purpose: &str, nonce: &str, ts: i64) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    // VEZHA-178 TL F4: the enrolment calls have their own payload prefix (the Hello's is `identity_v1`)
    m.update(format!("identity_mint_v1|{SERVER}|{purpose}|{nonce}|{ts}").as_bytes());
    hex(&m.finalize().into_bytes())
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
        // the server's answer carries the pending secret's expiry (TL F1); the tests' clock is NOW
        identity_pending_expires_at: Some(prost_types::Timestamp {
            seconds: NOW + 24 * 3_600,
            nanos: 0,
        }),
    }
}

/// Answers what the test queued, in order, and keeps every request it saw.
#[derive(Default)]
struct Scripted {
    mints: Mutex<VecDeque<Result<MintCertResponse, Status>>>,
    acks: Mutex<VecDeque<Result<AcknowledgeIdentityRotationResponse, Status>>>,
    mint_seen: Mutex<Vec<MintCertRequest>>,
    ack_seen: Mutex<Vec<AcknowledgeIdentityRotationRequest>>,
}

impl Scripted {
    fn mint_answers(self, answers: Vec<Result<MintCertResponse, Status>>) -> Self {
        *self.mints.lock().unwrap() = answers.into();
        self
    }

    fn ack_answers(
        self,
        answers: Vec<Result<AcknowledgeIdentityRotationResponse, Status>>,
    ) -> Self {
        *self.acks.lock().unwrap() = answers.into();
        self
    }
}

impl RenewalApi for Scripted {
    async fn mint_cert(&self, request: MintCertRequest) -> Result<MintCertResponse, Status> {
        self.mint_seen.lock().unwrap().push(request);
        self.mints
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Status::unavailable("nothing scripted")))
    }

    async fn acknowledge(
        &self,
        request: AcknowledgeIdentityRotationRequest,
    ) -> Result<AcknowledgeIdentityRotationResponse, Status> {
        self.ack_seen.lock().unwrap().push(request);
        self.acks
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Status::unavailable("nothing scripted")))
    }
}

fn promoted() -> Result<AcknowledgeIdentityRotationResponse, Status> {
    Ok(AcknowledgeIdentityRotationResponse { promoted: true })
}

fn dir_with(current: Option<&[u8]>, pending: Option<&[u8]>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    if let Some(current) = current {
        std::fs::write(dir.path().join("identity.secret"), hex(current)).unwrap();
    }
    if let Some(pending) = pending {
        // the file of VEZHA-178 TL F1: the hex secret, a newline, the expiry (Unix seconds)
        std::fs::write(
            dir.path().join("identity.pending"),
            format!("{}\n{}\n", hex(pending), NOW + 24 * 3_600),
        )
        .unwrap();
    }
    dir
}

fn current(dir: &tempfile::TempDir) -> Option<Vec<u8>> {
    crate::tls::load_identity_secret_from(dir.path())
}

fn pending(dir: &tempfile::TempDir) -> Option<Vec<u8>> {
    crate::tls::load_pending_identity_secret_from(dir.path())
}

/// MUTANT g3 (the pending secret is discarded on ANY error). FLIPPED by the TL decision F1 (see
/// TESTING.md `## VEZHA-178 / VEZHA-181 integration`): before, only `Unauthenticated` dropped the
/// pending secret and every other failure kept it; now NO failure drops it, `Unauthenticated`
/// included (the server answers every refusal with it), and only the expiry does (the next test).
/// Both files stay exactly as they were, and the error is returned for the retry.
#[tokio::test]
async fn no_failure_discards_the_pending_secret_not_even_unauthenticated() {
    for code in [
        Code::Unauthenticated,
        Code::Unavailable,
        Code::DeadlineExceeded,
        Code::Internal,
        Code::ResourceExhausted,
        Code::PermissionDenied,
        Code::Unknown,
        Code::Cancelled,
        Code::Aborted,
        Code::FailedPrecondition,
        Code::NotFound,
        Code::InvalidArgument,
    ] {
        let dir = dir_with(Some(&S1), Some(&S2));
        let api = Scripted::default().ack_answers(vec![Err(Status::new(code, "x"))]);
        let result = acknowledge_pending(&api, dir.path(), SERVER, NOW).await;
        assert!(
            matches!(&result, Err(RenewalError::Server(c, _)) if *c == code),
            "{code:?}: {result:?}"
        );
        assert_eq!(pending(&dir), Some(S2.to_vec()), "{code:?}: pending kept");
        assert_eq!(current(&dir), Some(S1.to_vec()), "{code:?}: current kept");
    }
}

/// MUTANTS g9 / g10 / g1 / g16: the renewal is signed with the CURRENT secret under the renewal's
/// label even while a pending secret is stored; the acknowledgement with the PENDING secret under
/// the acknowledgement's label; and nothing is promoted before the server answers (an
/// unreachable acknowledgement leaves current = S1, pending = S2).
#[tokio::test]
async fn proofs_use_the_right_secret_and_label_and_nothing_is_promoted_before_the_answer() {
    // (1) the acknowledgement fails to arrive after a renewal that found a pending secret stored
    let dir = dir_with(Some(&S1), Some(&S2));
    let api = Scripted::default()
        .mint_answers(vec![Ok(certificate(&S2))])
        .ack_answers(vec![Err(Status::unavailable("down"))]);
    renew(&api, dir.path(), SERVER, NOW)
        .await
        .expect("the certificate IS renewed");
    {
        let sent = api.mint_seen.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let r = &sent[0];
        assert!(r.bootstrap_token.is_empty(), "no made-up token");
        assert_eq!(r.server_id, SERVER);
        assert_eq!(
            r.identity_hmac_hex,
            mac(
                &S1,
                MINT_PURPOSE,
                &r.identity_nonce_hex,
                r.identity_timestamp
            ),
            "the renewal is proven with the CURRENT secret under the renewal label"
        );
        assert_eq!(r.identity_nonce_hex.len(), 32);
        let asked = api.ack_seen.lock().unwrap();
        assert_eq!(
            asked.len(),
            1,
            "the acknowledgement is attempted after the renewal"
        );
        let a = &asked[0];
        assert_eq!(
            a.identity_hmac_hex,
            mac(
                &S2,
                ACK_PURPOSE,
                &a.identity_nonce_hex,
                a.identity_timestamp
            ),
            "the acknowledgement is proven with the PENDING secret under the ack label"
        );
        assert_ne!(
            a.identity_nonce_hex, r.identity_nonce_hex,
            "a fresh nonce for each call"
        );
    }
    assert_eq!(
        current(&dir),
        Some(S1.to_vec()),
        "nothing promoted before the answer"
    );
    assert_eq!(pending(&dir), Some(S2.to_vec()));

    // (2) the answer arrives: the new secret becomes the current one
    let api = Scripted::default().ack_answers(vec![promoted()]);
    let outcome = acknowledge_pending(&api, dir.path(), SERVER, NOW)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Promoted);
    assert_eq!(current(&dir), Some(S2.to_vec()));
    assert_eq!(pending(&dir), None);
    assert!(!dir.path().join("identity.pending").exists());
}

/// MUTANT g8 (an answer `promoted: false` is taken as success): it is an error and keeps both
/// files.
#[tokio::test]
async fn an_answer_that_did_not_promote_changes_nothing() {
    let dir = dir_with(Some(&S1), Some(&S2));
    let api = Scripted::default().ack_answers(vec![Ok(AcknowledgeIdentityRotationResponse {
        promoted: false,
    })]);
    let result = acknowledge_pending(&api, dir.path(), SERVER, NOW).await;
    assert!(result.is_err(), "{result:?}");
    assert_eq!(current(&dir), Some(S1.to_vec()));
    assert_eq!(pending(&dir), Some(S2.to_vec()));
}

/// MUTANT g12 (a dropped pending secret takes the current one with it). FLIPPED twice: by the TL
/// decision F1 (an `Unauthenticated` answer no longer removes identity.pending: only the expiry
/// does) and by the TL re-review (the expiry alone no longer removes it either, the residual
/// lockout window): the file goes only when a Hello with the CURRENT secret is admitted and the
/// server's expiry (plus the 10 minute grace) has passed; `identity.secret` is never touched.
/// (Was `only_the_expiry_drops_the_pending_file_and_never_the_current_one`.)
#[tokio::test]
async fn the_expiry_alone_drops_nothing_only_an_admitted_current_hello_after_it_does() {
    // inside the grace after the server's expiry the secret is still kept (and still asked about)
    let dir = dir_with(Some(&S1), Some(&S2));
    let just_expired = NOW + 24 * 3_600 + 1;
    let api = Scripted::default().ack_answers(vec![Err(Status::unauthenticated("no"))]);
    assert!(acknowledge_pending(&api, dir.path(), SERVER, just_expired)
        .await
        .is_err());
    assert_eq!(pending(&dir), Some(S2.to_vec()), "kept inside the grace");
    // past the grace it is NOT acknowledged any more (no call) and NOT deleted either
    let long_gone = NOW + 24 * 3_600 + crate::tls::PENDING_FORGET_GRACE_SECS + 1;
    let api = Scripted::default();
    let outcome = acknowledge_pending(&api, dir.path(), SERVER, long_gone)
        .await
        .unwrap();
    assert_eq!(outcome, AckOutcome::Expired);
    assert!(
        api.ack_seen.lock().unwrap().is_empty(),
        "no call for an expired secret"
    );
    assert_eq!(
        pending(&dir),
        Some(S2.to_vec()),
        "the expiry alone deletes nothing"
    );
    assert!(dir.path().join("identity.pending").exists());
    // a Hello with the current secret admitted BEFORE the expiry (plus grace) leaves it
    note_admitted_with_current(dir.path(), just_expired);
    assert_eq!(pending(&dir), Some(S2.to_vec()), "still to be acknowledged");
    // an admitted Hello with the current secret after it drops it, and only it
    note_admitted_with_current(dir.path(), long_gone);
    assert_eq!(
        current(&dir),
        Some(S1.to_vec()),
        "the current secret is never touched"
    );
    assert_eq!(pending(&dir), None);
    assert!(!dir.path().join("identity.pending").exists());
}

/// QA finding F2 / F7, FLIPPED by the TL decision F1 (was `pinned_defect_a_throttled_acknowledgement_
/// after_a_lost_answer_locks_the_agent_out`, which asserted that the agent drops S2 on an
/// `Unauthenticated` answer and is left with the retired S1). The server answers `Unauthenticated`
/// (the one refusal) also for a THROTTLED peer, a skewed clock and a transient failure. The server
/// had ALREADY promoted S2 (an earlier acknowledgement whose answer was lost) and retired S1; the
/// retry is refused for a reason that has nothing to do with the secret. Now the agent keeps S2,
/// and its next Hello, refused with S1, is tried once more signed with S2 (QA F7: the agent used to
/// never sign a Hello with the pending secret), which the server admits: the agent is not locked
/// out and ends with S2 as its current secret.
#[tokio::test]
async fn a_throttled_acknowledgement_after_a_lost_answer_no_longer_locks_the_agent_out() {
    let dir = dir_with(Some(&S1), Some(&S2));
    let api = Scripted::default().ack_answers(vec![Err(Status::unauthenticated(
        "[0x000C001A] identity verification failed",
    ))]);
    let refused = acknowledge_pending(&api, dir.path(), SERVER, NOW).await;
    assert!(
        matches!(
            &refused,
            Err(RenewalError::Server(Code::Unauthenticated, _))
        ),
        "{refused:?}"
    );
    assert_eq!(
        pending(&dir),
        Some(S2.to_vec()),
        "S2, the server's current secret, is kept"
    );
    assert_eq!(current(&dir), Some(S1.to_vec()));

    // the Hello: the server retired S1 and knows S2 only
    let used = Mutex::new(Vec::<HelloSecret>::new());
    let connected = with_pending_fallback(dir.path(), |secret| {
        used.lock().unwrap().push(secret.clone());
        async move {
            match secret {
                HelloSecret::Current => {
                    Err(Box::new(IdentityRefused) as Box<dyn std::error::Error>)
                }
                HelloSecret::Pending(_) => Ok(()),
            }
        }
    })
    .await;
    assert!(connected.is_ok(), "{connected:?}");
    assert_eq!(
        *used.lock().unwrap(),
        vec![HelloSecret::Current, HelloSecret::Pending(S2.to_vec())],
        "the first attempt signs with the current secret, the second with the pending one"
    );
    // an admitted Hello with the pending secret makes it the current one
    note_admitted_with_pending(dir.path());
    assert_eq!(
        current(&dir),
        Some(S2.to_vec()),
        "the agent now holds the server's secret"
    );
    assert_eq!(pending(&dir), None);
}

/// A storage failure AFTER the pending secret was written (the certificate file cannot be
/// written) loses nothing: the pending file is there, the current secret is untouched, and the
/// next acknowledgement promotes it.
#[tokio::test]
async fn a_storage_failure_after_the_pending_write_loses_nothing() {
    let dir = dir_with(Some(&S1), None);
    // a directory where the certificate file goes: its write fails
    std::fs::create_dir(dir.path().join("client.crt")).unwrap();
    let api = Scripted::default().mint_answers(vec![Ok(certificate(&S2))]);
    let result = renew(&api, dir.path(), SERVER, NOW).await;
    assert!(
        matches!(result, Err(RenewalError::Storage(_))),
        "{result:?}"
    );
    assert_eq!(
        current(&dir),
        Some(S1.to_vec()),
        "the current secret is untouched"
    );
    assert_eq!(
        pending(&dir),
        Some(S2.to_vec()),
        "the pending secret was stored first"
    );
    assert!(
        api.ack_seen.lock().unwrap().is_empty(),
        "no acknowledgement while the credentials are not stored"
    );
    let api = Scripted::default().ack_answers(vec![promoted()]);
    assert_eq!(
        acknowledge_pending(&api, dir.path(), SERVER, NOW)
            .await
            .unwrap(),
        AckOutcome::Promoted
    );
    assert_eq!(current(&dir), Some(S2.to_vec()));
}

/// MUTANT g11 (the pending file is removed BEFORE the current one is replaced): when the current
/// file cannot be replaced, the pending file must still be there.
#[test]
fn a_promotion_that_cannot_replace_the_current_file_keeps_the_pending_one() {
    let dir = dir_with(None, Some(&S2));
    // a directory where identity.secret goes: the replacement fails
    std::fs::create_dir(dir.path().join("identity.secret")).unwrap();
    assert!(crate::tls::promote_pending_in(dir.path()).is_err());
    assert_eq!(
        pending(&dir),
        Some(S2.to_vec()),
        "the pending secret survived the failure"
    );
}

/// Partially written or damaged pending files are no pending secret: nothing is sent, nothing is
/// dropped from the current file, no panic.
#[tokio::test]
async fn an_undecodable_pending_file_is_ignored() {
    for junk in ["", "   \n", "abc", "zz11", "0x00", "\u{1F980}"] {
        let dir = dir_with(Some(&S1), None);
        std::fs::write(dir.path().join("identity.pending"), junk).unwrap();
        let api = Scripted::default();
        let outcome = acknowledge_pending(&api, dir.path(), SERVER, NOW)
            .await
            .unwrap();
        assert_eq!(outcome, AckOutcome::NothingPending, "{junk:?}");
        assert!(api.ack_seen.lock().unwrap().is_empty(), "{junk:?}");
        assert_eq!(current(&dir), Some(S1.to_vec()), "{junk:?}");
    }
}

/// A legacy agent (no identity secret) makes NO network call, writes NOTHING and gets the error
/// that names the way out; the made-up token never comes back (MUTANT g7).
#[tokio::test]
async fn a_legacy_agent_sends_nothing_and_writes_nothing() {
    let dir = dir_with(None, None);
    let api = Scripted::default();
    let result = renew(&api, dir.path(), SERVER, NOW).await;
    assert!(
        matches!(result, Err(RenewalError::NoIdentitySecret)),
        "{result:?}"
    );
    assert!(api.mint_seen.lock().unwrap().is_empty());
    assert!(api.ack_seen.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing was written"
    );
}

/// MUTANT g2 / g13: a renewal's pending secret never lands in identity.secret, and an enrolment
/// answer (not pending) replaces the current secret and clears an older pending file.
#[test]
fn a_pending_answer_and_an_enrolment_answer_write_different_files() {
    let dir = dir_with(Some(&S1), None);
    crate::tls::store_credentials_in(dir.path(), SERVER, &certificate(&S2)).unwrap();
    assert_eq!(current(&dir), Some(S1.to_vec()));
    assert_eq!(pending(&dir), Some(S2.to_vec()));
    let mut enrolment = certificate(&[0xC3; 32]);
    enrolment.identity_secret_pending = false;
    crate::tls::store_credentials_in(dir.path(), SERVER, &enrolment).unwrap();
    assert_eq!(current(&dir), Some(vec![0xC3; 32]));
    assert_eq!(
        pending(&dir),
        None,
        "an enrolment voids an older pending secret"
    );
}

/// MUTANT g5 (no temporary file and rename): `write_atomic` goes through `<name>.tmp`. With a
/// directory squatting on the temporary name the write FAILS and the old content stands (a direct
/// write would have replaced it).
#[test]
fn write_atomic_goes_through_a_temporary_file_and_leaves_the_old_content_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.key");
    std::fs::write(&path, b"OLD").unwrap();
    std::fs::create_dir(dir.path().join("client.key.tmp")).unwrap();
    assert!(crate::tls::write_atomic(&path, b"NEW").is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"OLD");
}

/// MUTANT g5b (mode 0644): every credential file is 0600 after a store, even when a leftover
/// temporary file of an earlier crash had looser permissions, and no temporary file stays behind.
#[cfg(unix)]
#[test]
fn every_credential_file_is_0600_and_no_temporary_file_stays() {
    use std::os::unix::fs::PermissionsExt;
    let dir = dir_with(Some(&S1), None);
    for leftover in ["identity.pending.tmp", "client.key.tmp"] {
        let p = dir.path().join(leftover);
        std::fs::write(&p, b"junk").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    crate::tls::store_credentials_in(dir.path(), SERVER, &certificate(&S2)).unwrap();
    for name in [
        "identity.pending",
        "client.crt",
        "client.key",
        "ca.crt",
        "cert_meta.json",
    ] {
        let mode = std::fs::metadata(dir.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name}");
    }
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".tmp"),
            "a temporary file stayed behind: {name}"
        );
    }
}

/// MUTANT g6 (no backoff) and the pacing against the 30 day certificate: after a failure nothing is
/// tried for 15 minutes, then it is; a success clears it. 15 minutes leave about 670 attempts in the
/// 7 day renewal window, so one bad day does not use the window up.
#[test]
fn the_backoff_blocks_for_exactly_fifteen_minutes_and_the_window_has_room() {
    let t0 = Instant::now();
    let mut backoff = Backoff::new();
    assert!(backoff.allows(t0));
    backoff.failed(t0);
    assert!(!backoff.allows(t0));
    assert!(!backoff.allows(t0 + Duration::from_secs(15 * 60 - 1)));
    assert!(backoff.allows(t0 + Duration::from_secs(15 * 60)));
    backoff.succeeded();
    assert!(backoff.allows(t0));
    let attempts_in_window = (7 * 24 * 3600) / RETRY_AFTER_FAILURE.as_secs();
    assert!(attempts_in_window >= 600, "{attempts_in_window}");
}
