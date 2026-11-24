//! Certificate renewal and the two-phase rotation of the identity secret, agent side
//! (VEZHA-178, VEZHA-181; the backend side is `grpc_modes/identity_rotation.rs`).
//!
//! The agent used to build a bootstrap token of its own (`{server_id}:{uuid}`) and call
//! `MintCert` with it; the backend never issued that token, so a renewal could never succeed.
//! Now a renewal is authorised by PROOF OF THE CURRENT IDENTITY SECRET, with the proof the Hello
//! already uses (`stream::sign_hello_with_secret`: HMAC-SHA256 over
//! `identity_v1|{server_id}|{session_id}|{nonce}|{timestamp}`, one scheme), the `session_id` slot
//! holding a fixed purpose label so that a proof made for one call is no proof for another.
//!
//! # The exchange
//!
//! 1. `MintCert` with the proof and no token. The answer carries a certificate and a PENDING
//!    secret (`identity_secret_pending`): the server keeps the old secret valid beside it.
//! 2. The agent stores the pending secret in `identity.pending` (atomically, BEFORE the
//!    certificate files) and leaves `identity.secret` alone: every Hello is still signed with the
//!    current secret, so a lost or half-processed answer cannot lock the agent out.
//! 3. `AcknowledgeIdentityRotation`, proven with the NEW secret. The server then retires the old
//!    secret and the agent replaces `identity.secret` with the pending one (atomically) and
//!    removes `identity.pending`.
//!
//! # Failure and crash behaviour
//!
//! * The `MintCert` answer is lost: nothing was written; the next attempt (after
//!   [`RETRY_AFTER_FAILURE`]) mints again with the old secret, and the server answers with the
//!   SAME pending secret while one is live.
//! * The acknowledgement (or its answer) is lost: `identity.pending` stays; the next connection
//!   attempt calls it again before anything else. If the server had already promoted, the
//!   proof made with the new secret is the server's current secret and the answer is
//!   `promoted: true` again (idempotent).
//! * The server does not know the pending secret (`Unauthenticated`: it expired after 24 h, or a
//!   later renewal replaced it): the pending file is dropped; the current secret was never
//!   touched, so the next renewal starts clean.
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

/// The purpose label of a renewal's proof (the Hello proof's `session_id` slot).
pub const MINT_PURPOSE: &str = "mint_cert_v1";
/// The purpose label of an acknowledgement's proof.
pub const ACK_PURPOSE: &str = "mint_ack_v1";

/// After a failed renewal the next one waits this long. The server counts a refused proof against
/// the caller's address, so a clock that is off must not turn every 5 s reconnect into a failure.
pub const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(15 * 60);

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
    /// The server does not know the pending secret; it was dropped (the current one stands).
    Discarded,
}

/// Resolves a pending secret left by an earlier renewal (see the module documentation). A
/// transport failure or any answer other than `Unauthenticated` leaves everything as it was and
/// is returned, so the next attempt tries again.
pub async fn acknowledge_pending<A: RenewalApi>(
    api: &A,
    data_dir: &Path,
    server_id: &str,
    now_unix: i64,
) -> Result<AckOutcome, RenewalError> {
    let Some(pending) = crate::tls::load_pending_identity_secret_from(data_dir) else {
        return Ok(AckOutcome::NothingPending);
    };
    let (identity_hmac_hex, identity_nonce_hex, identity_timestamp) =
        super::stream::sign_hello_with_secret(&pending, server_id, ACK_PURPOSE, now_unix);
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
        Err(status) if status.code() == Code::Unauthenticated => {
            crate::tls::discard_pending_in(data_dir);
            tracing::warn!(
                "The server does not know the pending identity secret (expired or replaced); \
                 it is dropped and the current one stays"
            );
            Ok(AckOutcome::Discarded)
        }
        Err(status) => Err(server_error(&status)),
    }
}

/// One renewal: `MintCert` with the proof of the current identity secret, the credentials stored,
/// then the acknowledgement. An acknowledgement that fails after the certificate was stored does
/// not fail the renewal (the certificate IS renewed); the pending secret is resolved by the next
/// [`acknowledge_pending`].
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
        super::stream::sign_hello_with_secret(&secret, server_id, MINT_PURPOSE, now_unix);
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

/// The pacing of renewals after a failure (pure: the caller gives the clock).
#[derive(Debug, Default)]
pub struct Backoff {
    last_failure: Option<Instant>,
}

impl Backoff {
    pub const fn new() -> Self {
        Self { last_failure: None }
    }

    /// Whether a renewal may be tried at `now`.
    pub fn allows(&self, now: Instant) -> bool {
        match self.last_failure {
            Some(at) => now.saturating_duration_since(at) >= RETRY_AFTER_FAILURE,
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

#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod tests;
