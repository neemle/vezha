//! VEZHA-178 / VEZHA-181, the TL re-review (`run5-identity-fix2`): the production wiring of the
//! identity fix in `stream.rs`, tested through the PRODUCTION functions with REAL `Welcome` values
//! and a server that checks the real Hello signature: `handle_welcome` (the `InvalidCert` mapping,
//! the promotion under the pending secret, the cleanup under the current one), `secret_for` /
//! `sign_hello_identity` (which secret signs the Hello) and `connect_once` (the fallback around the
//! stream). What each test pins, and the planted failure that makes it fail, is in
//! `rust-backend/TESTING.md`, `## VEZHA-178 / VEZHA-181 TL re-review fixes`.

use std::sync::Mutex;

use hmac::{Hmac, Mac};

use super::super::proto::{AdmissionStatus, RejectionReason, Welcome};
use super::super::renewal::{HelloSecret, IdentityRefused};
use super::{connect_once, handle_welcome, secret_for, sign_hello_identity};

const SERVER: &str = "5b0c1a2e-7d3f-4c8a-9e61-0a1b2c3d4e5f";
const SESSION: &str = "0b9c1d2e-3f40-4a51-8b62-7c83d94ea5f6";
const NOW: i64 = 1_800_000_000;
const S1: [u8; 32] = [0xA1; 32];
const S2: [u8; 32] = [0xB2; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The directory of an agent: the current secret, and a pending one with its expiry (the formats
/// the agent writes).
fn agent_dir(current: Option<&[u8]>, pending: Option<(&[u8], i64)>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    if let Some(current) = current {
        std::fs::write(dir.path().join("identity.secret"), hex(current)).unwrap();
    }
    if let Some((secret, expires_at)) = pending {
        std::fs::write(
            dir.path().join("identity.pending"),
            format!("{}\n{expires_at}\n", hex(secret)),
        )
        .unwrap();
    }
    dir
}

fn local_current(dir: &tempfile::TempDir) -> Option<Vec<u8>> {
    crate::tls::load_identity_secret_from(dir.path())
}

fn local_pending(dir: &tempfile::TempDir) -> Option<Vec<u8>> {
    crate::tls::load_pending_identity_secret_from(dir.path())
}

fn admitted() -> Welcome {
    Welcome {
        admission: AdmissionStatus::Admitted as i32,
        ..Default::default()
    }
}

fn rejected(reason: RejectionReason) -> Welcome {
    Welcome {
        admission: AdmissionStatus::Rejected as i32,
        rejection_reason: reason as i32,
        rejection_message: "no".to_string(),
        ..Default::default()
    }
}

/// The Hello's proof, computed here from the documented format and not by the agent's function.
fn expected_proof(secret: &[u8], nonce: &str, ts: i64) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    m.update(format!("identity_v1|{SERVER}|{SESSION}|{nonce}|{ts}").as_bytes());
    hex(&m.finalize().into_bytes())
}

/// The ingress's admission of a Hello, as far as the secrets go: the current secret admits, the
/// pending one admits and is promoted (the old one is retired), anything else is the one
/// `InvalidCert` refusal.
struct Server {
    current: Vec<u8>,
    pending: Option<Vec<u8>>,
    /// every Hello seen: (the secret it verified with or `None`, admitted)
    hellos: Mutex<Vec<bool>>,
}

impl Server {
    fn with(current: &[u8], pending: Option<&[u8]>) -> Self {
        Server {
            current: current.to_vec(),
            pending: pending.map(<[u8]>::to_vec),
            hellos: Mutex::new(Vec::new()),
        }
    }

    fn answer(&mut self, proof: &(String, String, i64)) -> Welcome {
        let (hmac, nonce, ts) = proof;
        let admitted_now = if *hmac == expected_proof(&self.current, nonce, *ts) {
            true
        } else if self
            .pending
            .as_deref()
            .is_some_and(|p| *hmac == expected_proof(p, nonce, *ts))
        {
            self.current = self.pending.take().unwrap();
            true
        } else {
            false
        };
        self.hellos.lock().unwrap().push(admitted_now);
        if admitted_now {
            admitted()
        } else {
            rejected(RejectionReason::InvalidCert)
        }
    }
}

/// One stream attempt without a network: the Hello is signed by the production signer, the server
/// answers it, the production `handle_welcome` decides.
fn open(
    server: &Mutex<Server>,
    dir: &std::path::Path,
    secret: HelloSecret,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    let proof = sign_hello_identity(SERVER, SESSION, &secret, dir);
    let welcome = server.lock().unwrap().answer(&proof);
    handle_welcome(&welcome, &secret, dir, NOW)?;
    Ok("streaming")
}

// ---------------------------------------------------------------------------
// handle_welcome
// ---------------------------------------------------------------------------

/// The identity refusal (`InvalidCert`) is the `IdentityRefused` marker that makes `connect_once`
/// try the pending secret; every other rejection is a plain error that does not. Whatever the
/// secret the Hello was signed with.
#[test]
fn an_invalid_cert_rejection_is_the_identity_refusal_and_every_other_rejection_is_a_plain_error() {
    let dir = agent_dir(Some(&S1), None);
    for secret in [HelloSecret::Current, HelloSecret::Pending(S2.to_vec())] {
        let err = handle_welcome(
            &rejected(RejectionReason::InvalidCert),
            &secret,
            dir.path(),
            NOW,
        )
        .expect_err("a rejection is an error");
        assert!(
            err.is::<IdentityRefused>(),
            "InvalidCert must be the identity refusal: {err}"
        );
        for reason in [
            RejectionReason::Unspecified,
            RejectionReason::ServerNotFound,
            RejectionReason::IpMismatchRejected,
            RejectionReason::ClusterDisabled,
        ] {
            let err = handle_welcome(&rejected(reason), &secret, dir.path(), NOW)
                .expect_err("a rejection is an error");
            assert!(
                !err.is::<IdentityRefused>(),
                "{reason:?} is not an identity refusal"
            );
            assert_eq!(err.to_string(), "Connection rejected", "{reason:?}");
        }
    }
}

/// An admitted Welcome under the PENDING secret means the server promoted it: it is the current
/// secret on disk afterwards and the pending file is gone. A rejection under it changes nothing.
#[test]
fn an_admitted_welcome_under_the_pending_secret_promotes_it_on_disk() {
    let dir = agent_dir(Some(&S1), Some((&S2, NOW + 86_400)));
    handle_welcome(
        &rejected(RejectionReason::InvalidCert),
        &HelloSecret::Pending(S2.to_vec()),
        dir.path(),
        NOW,
    )
    .expect_err("rejected");
    assert_eq!(
        local_current(&dir),
        Some(S1.to_vec()),
        "a rejection promotes nothing"
    );
    assert_eq!(local_pending(&dir), Some(S2.to_vec()));

    handle_welcome(
        &admitted(),
        &HelloSecret::Pending(S2.to_vec()),
        dir.path(),
        NOW,
    )
    .expect("admitted");
    assert_eq!(
        local_current(&dir),
        Some(S2.to_vec()),
        "the pending secret is current"
    );
    assert_eq!(local_pending(&dir), None);
}

/// An admitted Welcome under the CURRENT secret leaves a live pending secret alone (its
/// acknowledgement is still to be retried) and drops one that has expired.
#[test]
fn an_admitted_welcome_under_the_current_secret_drops_only_an_expired_pending_secret() {
    let live = agent_dir(Some(&S1), Some((&S2, NOW + 86_400)));
    handle_welcome(&admitted(), &HelloSecret::Current, live.path(), NOW).expect("admitted");
    assert_eq!(local_current(&live), Some(S1.to_vec()));
    assert_eq!(local_pending(&live), Some(S2.to_vec()), "live: kept");

    let expired = agent_dir(Some(&S1), Some((&S2, NOW - 86_400)));
    handle_welcome(&admitted(), &HelloSecret::Current, expired.path(), NOW).expect("admitted");
    assert_eq!(local_current(&expired), Some(S1.to_vec()));
    assert_eq!(
        local_pending(&expired),
        None,
        "expired and the current Hello admitted"
    );
}

// ---------------------------------------------------------------------------
// secret_for / sign_hello_identity
// ---------------------------------------------------------------------------

/// Which secret signs the Hello: the current one from disk for `Current`, the pending one that was
/// given (never the current one) for `Pending`, nothing for a legacy agent.
#[test]
fn the_pending_secret_signs_the_second_hello_and_the_current_one_the_first() {
    let dir = agent_dir(Some(&S1), Some((&S2, NOW + 86_400)));
    assert_eq!(
        secret_for(&HelloSecret::Current, dir.path()),
        Some(S1.to_vec())
    );
    assert_eq!(
        secret_for(&HelloSecret::Pending(S2.to_vec()), dir.path()),
        Some(S2.to_vec())
    );

    let (hmac, nonce, ts) = sign_hello_identity(SERVER, SESSION, &HelloSecret::Current, dir.path());
    assert_eq!(hmac, expected_proof(&S1, &nonce, ts));
    let (hmac, nonce, ts) = sign_hello_identity(
        SERVER,
        SESSION,
        &HelloSecret::Pending(S2.to_vec()),
        dir.path(),
    );
    assert_eq!(
        hmac,
        expected_proof(&S2, &nonce, ts),
        "signed with the pending secret"
    );
    assert_ne!(hmac, expected_proof(&S1, &nonce, ts));

    // a legacy agent has no secret: an unsigned Hello
    let legacy = agent_dir(None, None);
    assert_eq!(secret_for(&HelloSecret::Current, legacy.path()), None);
    assert_eq!(
        sign_hello_identity(SERVER, SESSION, &HelloSecret::Current, legacy.path()),
        (String::new(), String::new(), 0)
    );
}

// ---------------------------------------------------------------------------
// connect_once: the stream-level flow through the production fallback
// ---------------------------------------------------------------------------

/// THE LOCKOUT OF THE TL REVIEW at the stream level: the server promoted S2 and retired S1, the
/// agent never heard (S1 current, S2 pending on disk). The first Hello (S1) is refused, the
/// production `connect_once` makes the second one with S2, which is admitted, and the agent ends
/// with S2 as its current secret. The same when the pending secret is long expired by the agent's
/// clock (the residual window of the re-review).
#[tokio::test]
async fn a_hello_refused_with_the_retired_secret_is_admitted_with_the_pending_one_and_promoted() {
    for expires_at in [NOW + 86_400, NOW - 30 * 86_400] {
        let dir = agent_dir(Some(&S1), Some((&S2, expires_at)));
        let server = Mutex::new(Server::with(&S2, None));
        let result = connect_once(dir.path(), |secret| {
            let attempt = open(&server, dir.path(), secret);
            async move { attempt }
        })
        .await;
        assert_eq!(result.expect("the agent is let in"), "streaming");
        assert_eq!(
            *server.lock().unwrap().hellos.lock().unwrap(),
            vec![false, true],
            "the retired secret first, then the pending one (expiry {expires_at})"
        );
        assert_eq!(local_current(&dir), Some(S2.to_vec()));
        assert_eq!(local_pending(&dir), None);
    }
}

/// With nothing pending a refused Hello is made once and its refusal returned; an admitted first
/// Hello makes no second one and leaves a live pending secret alone; a Hello that fails for another
/// reason is not retried.
#[tokio::test]
async fn the_fallback_makes_exactly_the_attempts_it_should() {
    // nothing pending
    let dir = agent_dir(Some(&S1), None);
    let server = Mutex::new(Server::with(&S2, None));
    let err = connect_once(dir.path(), |secret| {
        let attempt = open(&server, dir.path(), secret);
        async move { attempt }
    })
    .await
    .expect_err("refused");
    assert!(err.is::<IdentityRefused>());
    assert_eq!(server.lock().unwrap().hellos.lock().unwrap().len(), 1);

    // admitted at once, a live pending secret is not touched
    let dir = agent_dir(Some(&S1), Some((&S2, NOW + 86_400)));
    let server = Mutex::new(Server::with(&S1, Some(&S2)));
    connect_once(dir.path(), |secret| {
        let attempt = open(&server, dir.path(), secret);
        async move { attempt }
    })
    .await
    .expect("admitted");
    assert_eq!(*server.lock().unwrap().hellos.lock().unwrap(), vec![true]);
    assert_eq!(local_current(&dir), Some(S1.to_vec()));
    assert_eq!(local_pending(&dir), Some(S2.to_vec()));

    // admitted at once with an EXPIRED pending secret: the pending file goes
    let dir = agent_dir(Some(&S1), Some((&S2, NOW - 86_400)));
    let server = Mutex::new(Server::with(&S1, None));
    connect_once(dir.path(), |secret| {
        let attempt = open(&server, dir.path(), secret);
        async move { attempt }
    })
    .await
    .expect("admitted");
    assert_eq!(local_current(&dir), Some(S1.to_vec()));
    assert_eq!(local_pending(&dir), None);

    // a failure that is not an identity refusal is not retried
    let dir = agent_dir(Some(&S1), Some((&S2, NOW + 86_400)));
    let calls = Mutex::new(0);
    let err = connect_once(dir.path(), |_secret| {
        *calls.lock().unwrap() += 1;
        async { Err::<(), Box<dyn std::error::Error>>("Connection rejected".into()) }
    })
    .await
    .expect_err("a plain rejection");
    assert!(!err.is::<IdentityRefused>());
    assert_eq!(*calls.lock().unwrap(), 1);
}
