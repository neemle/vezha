//! Certificate renewal and the two-phase rotation of the identity secret, agent side
//! (VEZHA-178, VEZHA-181; the backend side is `grpc_modes/identity_rotation.rs`).
//!
//! The agent used to build a bootstrap token of its own (`{server_id}:{uuid}`) and call
//! `MintCert` with it; the backend never issued that token, so a renewal could never succeed.
//! Now a renewal is authorised by PROOF OF THE CURRENT IDENTITY SECRET, with the Hello's scheme
//! under its own payload prefix (`stream::sign_enrolment_with_secret`: HMAC-SHA256 over
//! `identity_mint_v1|{server_id}|{purpose}|{nonce}|{timestamp}`; the Hello's is `identity_v1|...`,
//! so no Hello is an enrolment proof and no enrolment proof is a Hello), the purpose slot holding a
//! fixed label so that a proof made for one call is no proof for the other.
//!
//! # The exchange
//!
//! 1. `MintCert` with the proof and no token. The answer carries a certificate and a PENDING
//!    secret (`identity_secret_pending`) with its expiry (`identity_pending_expires_at`): the
//!    server keeps the old secret valid beside it.
//! 2. The agent stores the pending secret and its expiry in `identity.pending` (one atomic write,
//!    BEFORE the certificate files) and leaves `identity.secret` alone: every Hello is still signed
//!    with the current secret, so a lost or half-processed answer cannot lock the agent out.
//! 3. `AcknowledgeIdentityRotation`, proven with the NEW secret. The server then retires the old
//!    secret and the agent replaces `identity.secret` with the pending one (atomically) and
//!    removes `identity.pending`.
//!
//! # The rule that keeps the agent from being locked out (VEZHA-178 TL F1)
//!
//! The server answers EVERY refusal of an enrolment call with the one `Unauthenticated` answer: an
//! unknown secret, but also a throttled peer, a clock that is off, a replayed proof. So the agent
//! never reads `Unauthenticated` as "the server does not know my pending secret":
//!
//! * `identity.pending` is deleted only after a successful promotion, or when a Hello signed with
//!   the CURRENT secret was admitted AND the pending secret's expiry has passed
//!   ([`note_admitted_with_current`], [`crate::tls::PendingIdentity::forgettable_at`]: the
//!   server's expiry, plus a grace for the clocks). The expiry alone deletes nothing: an agent
//!   whose clock is wrong, or that was offline across the expiry, must still be able to offer the
//!   pending secret once (below); an admitted Hello with the current secret proves that the
//!   server never promoted it (a promotion retires the old secret), so nothing is lost by then.
//! * When the server has already promoted (the acknowledgement was applied and its answer lost) and
//!   every later call of the agent is refused or cannot reach the enrolment endpoint, the Hello is
//!   the way back: a Hello refused for identity is tried once more, signed with the pending secret
//!   ([`with_pending_fallback`]), which the server accepts as the current one (or promotes). The
//!   fallback is made EVEN AFTER the expiry: a server that never promoted refuses it, harmlessly
//!   (one refused Hello), a server that did promote admits it. An admitted Hello with the pending
//!   secret makes it the current one here too ([`note_admitted_with_pending`]).
//! * The acknowledgement is retried at most every [`RETRY_ACK_AFTER_FAILURE`], so a refused one
//!   (which the server counts against the caller's address) is not repeated at every reconnect.
//!
//! # Other failure and crash behaviour
//!
//! * The `MintCert` answer is lost: nothing was written; the next attempt (after
//!   [`RETRY_AFTER_FAILURE`]) mints again with the old secret, and the server answers with the
//!   SAME pending secret while one is live.
//! * The acknowledgement (or its answer) is lost: `identity.pending` stays. If the server had
//!   already promoted, the proof made with the new secret is the server's current secret and the
//!   retried answer is `promoted: true` again (idempotent); until then the Hello fallback above
//!   authenticates the agent.
//! * A crash between replacing `identity.secret` and removing `identity.pending` leaves the same
//!   secret in both files; the next acknowledgement is answered `promoted: true` and the
//!   cleanup finishes.
//! * An agent with no identity secret at all (a legacy agent) cannot renew: it logs the way out
//!   (an administrator's reconnect OTP) instead of inventing a token.
//!
//! No secret, proof or nonce is ever put in a log line: the lines carry the server id, the gRPC
//! code and the server's fixed answer text.

use std::future::Future;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tonic::Code;

use super::proto::{
    AcknowledgeIdentityRotationRequest, AcknowledgeIdentityRotationResponse, MintCertRequest,
    MintCertResponse,
};

/// The purpose label of a renewal's proof (the proof's `session_id` slot).
pub const MINT_PURPOSE: &str = "mint_cert_v1";
/// The purpose label of an acknowledgement's proof.
pub const ACK_PURPOSE: &str = "mint_ack_v1";

/// After a failed renewal the next one waits this long. The server counts a refused proof against
/// the caller's address, so a clock that is off must not turn every 5 s reconnect into a failure.
pub const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(15 * 60);

/// After a failed acknowledgement the next one waits this long (the Hello fallback covers the time
/// in between: a lost answer is resolved at the next connection, not by hammering the endpoint).
pub const RETRY_ACK_AFTER_FAILURE: Duration = Duration::from_secs(5 * 60);

/// The two enrollment calls of the exchange (the real ones are `client::EnrollmentApi`; the tests
/// give a fake).
pub trait RenewalApi {
    fn mint_cert(
        &self,
        request: MintCertRequest,
    ) -> impl Future<Output = Result<MintCertResponse, tonic::Status>>;

    fn acknowledge(
        &self,
        request: AcknowledgeIdentityRotationRequest,
    ) -> impl Future<Output = Result<AcknowledgeIdentityRotationResponse, tonic::Status>>;
}

#[derive(Debug)]
pub enum RenewalError {
    /// No identity secret on this agent: nothing to prove with (a legacy agent).
    NoIdentitySecret,
    /// The server answered with a status (the code and its fixed text, never a secret).
    Server(Code, String),
    /// The credentials could not be stored.
    Storage(String),
}

impl std::fmt::Display for RenewalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoIdentitySecret => f.write_str(
                "this agent has no identity secret, so it cannot prove who it is to renew its \
                 certificate: ask an administrator for a reconnect OTP and run `vezha-agent reconnect`",
            ),
            Self::Server(code, text) => write!(f, "the server answered {code:?}: {text}"),
            Self::Storage(e) => write!(f, "could not store the credentials: {e}"),
        }
    }
}

impl std::error::Error for RenewalError {}

fn server_error(status: &tonic::Status) -> RenewalError {
    RenewalError::Server(status.code(), status.message().to_string())
}

/// What [`acknowledge_pending`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum AckOutcome {
    /// No pending secret: nothing to do.
    NothingPending,
    /// The server acknowledged; the pending secret is now the current one.
    Promoted,
    /// The pending secret's expiry has passed: no call was made and NOTHING was deleted (the file
    /// stays for the Hello fallback and goes only when a Hello with the current secret is
    /// admitted, [`note_admitted_with_current`]).
    Expired,
}

/// Resolves a pending secret left by an earlier renewal (see the module documentation). A pending
/// secret whose expiry has passed is neither acknowledged (no call) nor deleted
/// ([`AckOutcome::Expired`]). Any failure, whatever the server's
/// answer (`Unauthenticated` included: it is the answer of every refusal), leaves everything as it
/// was and is returned, so a later attempt tries again.
pub async fn acknowledge_pending<A: RenewalApi>(
    api: &A,
    data_dir: &Path,
    server_id: &str,
    now_unix: i64,
) -> Result<AckOutcome, RenewalError> {
    let Some(pending) = crate::tls::load_pending_identity_from(data_dir) else {
        return Ok(AckOutcome::NothingPending);
    };
    if pending.forgettable_at(now_unix) {
        // NOT deleted here (VEZHA-178 TL re-review): the clock of this agent may be the wrong one
        // and the server may have promoted after all; the Hello decides, see
        // `note_admitted_with_current`
        tracing::warn!(
            "The pending identity secret expired without being acknowledged; it is kept until a \
             Hello with the current secret is admitted"
        );
        return Ok(AckOutcome::Expired);
    }
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) =
        super::stream::sign_enrolment_with_secret(
            &pending.secret,
            server_id,
            ACK_PURPOSE,
            now_unix,
        );
    let request = AcknowledgeIdentityRotationRequest {
        server_id: server_id.to_string(),
        identity_hmac_hex,
        identity_nonce_hex,
        identity_timestamp,
    };
    match api.acknowledge(request).await {
        Ok(response) if response.promoted => {
            crate::tls::promote_pending_in(data_dir)
                .map_err(|e| RenewalError::Storage(e.to_string()))?;
            tracing::info!("Identity secret rotation acknowledged and applied");
            Ok(AckOutcome::Promoted)
        }
        Ok(_) => Err(RenewalError::Server(
            Code::Unknown,
            "the server did not promote the new identity secret".to_string(),
        )),
        Err(status) => {
            if status.code() == Code::Unauthenticated {
                // NOT "the server does not know the secret": a throttle, a clock that is off and a
                // replay get this answer too. The secret is kept.
                tracing::warn!(
                    "The server refused the identity secret acknowledgement; the pending secret \
                     is kept and the next attempt tries again"
                );
            }
            Err(server_error(&status))
        }
    }
}

/// One renewal: `MintCert` with the proof of the current identity secret, the credentials stored,
/// then the acknowledgement. An acknowledgement that fails after the certificate was stored does
/// not fail the renewal (the certificate IS renewed); the pending secret is resolved by the next
/// [`acknowledge_pending`] or by the Hello fallback.
pub async fn renew<A: RenewalApi>(
    api: &A,
    data_dir: &Path,
    server_id: &str,
    now_unix: i64,
) -> Result<(), RenewalError> {
    let Some(secret) = crate::tls::load_identity_secret_from(data_dir) else {
        return Err(RenewalError::NoIdentitySecret);
    };
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) =
        super::stream::sign_enrolment_with_secret(&secret, server_id, MINT_PURPOSE, now_unix);
    let request = MintCertRequest {
        bootstrap_token: String::new(),
        server_id: server_id.to_string(),
        identity_hmac_hex,
        identity_nonce_hex,
        identity_timestamp,
    };
    let cert = api.mint_cert(request).await.map_err(|s| server_error(&s))?;
    crate::tls::store_credentials_in(data_dir, server_id, &cert)
        .map_err(|e| RenewalError::Storage(e.to_string()))?;
    tracing::info!("Certificate renewed successfully (serial={})", cert.serial);
    if cert.identity_secret_pending {
        if let Err(e) = acknowledge_pending(api, data_dir, server_id, now_unix).await {
            tracing::warn!("Identity secret not acknowledged yet, will retry: {e}");
        }
    }
    Ok(())
}

/// The secret a Hello is signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloSecret {
    /// The current identity secret (`identity.secret`): every first attempt.
    Current,
    /// The pending secret of an unacknowledged rotation: the second attempt after a Hello was
    /// refused for identity (VEZHA-178 TL F1).
    Pending(Vec<u8>),
}

/// A Hello the server refused for identity (rejection reason `InvalidCert`, the one answer for an
/// unknown id, a secret that is not the server's, a stale clock...). The marker
/// [`with_pending_fallback`] looks for.
#[derive(Debug)]
pub struct IdentityRefused;

impl std::fmt::Display for IdentityRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection rejected")
    }
}

impl std::error::Error for IdentityRefused {}

/// Runs `attempt` (one connection attempt: the Hello and the stream behind it) with the current
/// secret; when the server refuses its Hello for identity and a pending secret is on disk, runs it
/// once more with that secret (VEZHA-178 TL F1), also when its expiry has passed (VEZHA-178 TL
/// re-review: the agent's clock may be the wrong one, and a server that never promoted refuses the
/// secret harmlessly). Any other outcome, and a refusal with nothing pending, is returned as it is. The agent's lockout case this closes: the server
/// promoted the new secret (the acknowledgement was applied) and the agent never heard, so the
/// current secret on disk is the retired one.
pub async fn with_pending_fallback<T, F, Fut>(
    data_dir: &Path,
    mut attempt: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: FnMut(HelloSecret) -> Fut,
    Fut: Future<Output = Result<T, Box<dyn std::error::Error>>>,
{
    let first = attempt(HelloSecret::Current).await;
    let refused = matches!(&first, Err(e) if e.is::<IdentityRefused>());
    if !refused {
        return first;
    }
    let Some(pending) = crate::tls::load_pending_identity_from(data_dir) else {
        return first;
    };
    drop(first);
    tracing::warn!(
        "The Hello was refused for identity and a rotation is pending: trying once more with \
         the pending identity secret"
    );
    attempt(HelloSecret::Pending(pending.secret)).await
}

/// A Hello signed with the CURRENT secret was admitted: the server never promoted the pending
/// secret (a promotion retires the old one), so a pending secret whose expiry has passed
/// ([`crate::tls::PendingIdentity::forgettable_at`]) is of no use any more and goes. A pending
/// secret that has not expired stays: its acknowledgement is still to be retried. This is the
/// ONLY place where an expired pending secret is deleted.
pub fn note_admitted_with_current(data_dir: &Path, now_unix: i64) {
    let Some(pending) = crate::tls::load_pending_identity_from(data_dir) else {
        return;
    };
    if pending.forgettable_at(now_unix) {
        crate::tls::discard_pending_in(data_dir);
        tracing::info!(
            "The pending identity secret expired without being acknowledged and the current one \
             is admitted: the pending one is dropped"
        );
    }
}

/// A Hello signed with the pending secret was admitted: the server has promoted it, so it becomes
/// the current secret here (atomically; the pending file goes after).
pub fn note_admitted_with_pending(data_dir: &Path) {
    match crate::tls::promote_pending_in(data_dir) {
        Ok(true) => {
            tracing::info!("Admitted with the pending identity secret: it is now the current one")
        }
        Ok(false) => {}
        Err(e) => tracing::warn!("Could not store the promoted identity secret: {e}"),
    }
}

/// The renewal check of every connection attempt (`stream::try_renew_cert` gives it the process's
/// state; the tests give it their own): first a pending identity secret of an earlier renewal is
/// acknowledged (a no-op when there is none), then, when the certificate is within 7 days of
/// expiry, it is renewed by proof of the current identity secret.
///
/// A pending secret is acknowledged at most every [`RETRY_ACK_AFTER_FAILURE`] (`ack_backoff`): a
/// failure of any kind (the server's refusal included) is not repeated at every reconnect, the
/// Hello fallback authenticates the agent in the meantime (VEZHA-178 TL F1). A failed
/// acknowledgement does not stop the renewal check. A failed renewal is not tried again for
/// [`RETRY_AFTER_FAILURE`] (`renew_backoff`).
pub async fn renewal_check<A: RenewalApi>(
    api: &A,
    data_dir: &Path,
    server_id: &str,
    now_unix: i64,
    now: Instant,
    ack_backoff: &Mutex<Backoff>,
    renew_backoff: &Mutex<Backoff>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ack_allowed = ack_backoff
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allows(now);
    if ack_allowed {
        let ack = acknowledge_pending(api, data_dir, server_id, now_unix).await;
        let mut ack_backoff = ack_backoff.lock().unwrap_or_else(|e| e.into_inner());
        match ack {
            Ok(_) => ack_backoff.succeeded(),
            Err(e) => {
                ack_backoff.failed(now);
                tracing::warn!("Identity secret not acknowledged: {e}");
            }
        }
    }
    let meta = crate::tls::load_cert_meta_from(data_dir)?;
    let not_after = prost_types::Timestamp {
        seconds: meta.not_after_seconds,
        nanos: meta.not_after_nanos,
    };
    if !crate::tls::needs_renewal(&not_after) {
        return Ok(());
    }
    let allowed = renew_backoff
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allows(now);
    if !allowed {
        return Ok(());
    }
    tracing::info!("Certificate nearing expiry, renewing");
    let result = renew(api, data_dir, server_id, now_unix).await;
    let mut renew_backoff = renew_backoff.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(()) => {
            renew_backoff.succeeded();
            // the renewal's own acknowledgement failed (its answer may be lost): the next try is
            // paced like any failed acknowledgement, the Hello fallback covers the time between
            if crate::tls::load_pending_identity_from(data_dir).is_some() {
                ack_backoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .failed(now);
            }
        }
        Err(e) => {
            renew_backoff.failed(now);
            return Err(e.into());
        }
    }
    Ok(())
}

/// The pacing of renewals after a failure (pure: the caller gives the clock).
#[derive(Debug)]
pub struct Backoff {
    delay: Duration,
    last_failure: Option<Instant>,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

impl Backoff {
    /// The pacing of renewals ([`RETRY_AFTER_FAILURE`]).
    pub const fn new() -> Self {
        Self::with_delay(RETRY_AFTER_FAILURE)
    }

    pub const fn with_delay(delay: Duration) -> Self {
        Self {
            delay,
            last_failure: None,
        }
    }

    /// Whether an attempt may be made at `now`.
    pub fn allows(&self, now: Instant) -> bool {
        match self.last_failure {
            Some(at) => now.saturating_duration_since(at) >= self.delay,
            None => true,
        }
    }

    pub fn failed(&mut self, now: Instant) {
        self.last_failure = Some(now);
    }

    pub fn succeeded(&mut self) {
        self.last_failure = None;
    }
}

/// The process's pacing of renewals.
pub static BACKOFF: Mutex<Backoff> = Mutex::new(Backoff::new());

/// The process's pacing of acknowledgement retries.
pub static ACK_BACKOFF: Mutex<Backoff> = Mutex::new(Backoff::with_delay(RETRY_ACK_AFTER_FAILURE));

#[cfg(test)]
mod qa2_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
pub(crate) mod tests;
