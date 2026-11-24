//! The renewal of an agent's certificate and the two-phase rotation of its identity secret
//! (VEZHA-178, VEZHA-181).
//!
//! # What was wrong
//!
//! `MintCert` accepted only a bootstrap token that an OTP join or reconnect had issued, so an
//! agent that is already enrolled could never renew its 30-day certificate (the agent made up a
//! token the backend never issued: VEZHA-178), and a mint stored the new identity secret BEFORE
//! the response that carries it was delivered: a response lost on the way left the agent with the
//! old secret and the server with the new one, and only an admin's reconnect OTP got it back
//! (VEZHA-181).
//!
//! # What is built (the decision of the orchestrator, refined here; see TESTING.md
//! `## VEZHA-178 / VEZHA-181` for every refinement)
//!
//! * A RENEWAL is a `MintCert` with no bootstrap token and the fields of a proof (additive
//!   fields of `MintCertRequest`, `proto/vezha/v1/enrollment.proto`). The proof is the Hello's
//!   proof, not a second scheme: `HMAC-SHA256(identity_secret, "identity_v1|{server_id}|{purpose}|
//!   {nonce}|{timestamp}")`, checked by the very function the Hello uses
//!   (`check_identity_proof`: constant-time comparison, the +-120 s window, the same work for an
//!   unknown server as for a wrong proof). The Hello's `session_id` slot holds a fixed PURPOSE
//!   label ([`MINT_PURPOSE`], [`ACK_PURPOSE`]) so a proof made for one call cannot be played in
//!   another (a Hello with such a `session_id` is refused: [`is_reserved_purpose`]). A verified
//!   proof's nonce is remembered (the Hello's `ReplayGuard`): a proof is good once.
//! * The new secret is stored as PENDING (`servers.pending_identity_secret`, with its expiry:
//!   24 h): the current secret stays valid beside it. ONE pending secret per server (one column):
//!   a second renewal while a pending secret is live is answered with the SAME pending secret
//!   (so a retry after a lost response, and concurrent renewals, converge on one secret) and a
//!   fresh certificate.
//! * The pending secret is PROMOTED (it becomes the current one, the old one is retired) by the
//!   first of: the agent's acknowledgement (`AcknowledgeIdentityRotation`, proven with the NEW
//!   secret) or a Hello signed with the new secret ([`promote`], from `resolve_admission`). An
//!   unacknowledged pending secret expires ([`expire_server`], [`sweep_expired`]): lazily, when a
//!   renewal meets it, and by the sweeper of the enrollment server.
//! * A server WITHOUT an identity secret (a legacy server, NULL) cannot renew: there is nothing
//!   to prove with, and a bare server id is no identity (VEZHA-158). The request is refused like
//!   any other wrong proof; its first secret comes only from an admin reconnect OTP
//!   (`ReconnectWithOtp`, then `MintCert` with the token: unchanged, current at once, and it
//!   clears a pending rotation).
//! * Every refusal of a renewal or an acknowledgement is ONE answer ([`REFUSAL`]): an unknown
//!   server, a legacy server, a wrong, stale or replayed proof, an owner that may not run agents.
//!   The cause is in the server log with the server id, never a secret.
//! * Audit rows (written by the statement that does the transition, so a row exists if and only
//!   if the transition happened): `AgentCertRenew` (a pending secret was issued or re-issued),
//!   `AgentIdentityPromote` (metadata `via`: `ack` or `hello`), `AgentIdentityExpire`. Their
//!   metadata is the ids and flags, never a secret. Process-wide counters: [`counters`].

use super::*;

use counters_impl::COUNTERS;

/// The purpose label of a renewal's proof (in the Hello proof's `session_id` slot).
pub(crate) const MINT_PURPOSE: &str = "mint_cert_v1";
/// The purpose label of an acknowledgement's proof.
pub(crate) const ACK_PURPOSE: &str = "mint_ack_v1";

/// How long an unacknowledged pending secret lives.
pub(crate) const PENDING_TTL_SECS: i64 = 24 * 60 * 60;

/// How often the sweeper of the enrollment server expires pending secrets nobody asked about.
const SWEEP_INTERVAL: StdDuration = StdDuration::from_secs(10 * 60);
/// At most this many servers per sweep (the rest at the next one).
const SWEEP_BATCH: i64 = 200;

/// The ONE answer to a renewal or an acknowledgement that is not authorised. The same text for
/// every cause (an unknown server id, a legacy server, a wrong, stale or replayed proof, an owner
/// that may not run agents), so that an unauthenticated peer learns nothing about which ids
/// exist or what part of the proof was wrong.
const REFUSAL: &str = "[0x000C001A] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)";

/// Whether `label` (a Hello's `session_id`) is one of the purpose labels of the enrolment calls.
pub(crate) fn is_reserved_purpose(label: &str) -> bool {
    label == MINT_PURPOSE || label == ACK_PURPOSE
}

/// Whether `request` is a renewal: no bootstrap token, and at least one field of a proof.
pub(crate) fn is_renewal_request(request: &grpc::MintCertRequest) -> bool {
    request.bootstrap_token.is_empty()
        && (!request.server_id.is_empty()
            || !request.identity_hmac_hex.is_empty()
            || !request.identity_nonce_hex.is_empty()
            || request.identity_timestamp != 0)
}

/// What the process has done with rotations, for tests and for the log (this process only: the
/// enrollment and the ingress are separate processes, and neither exposes `/metrics`).
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    /// A pending secret was issued (the renewal's first answer).
    pub staged: u64,
    /// A renewal was answered with the pending secret that was already live (a retry).
    pub reissued: u64,
    pub promoted_by_ack: u64,
    pub promoted_by_hello: u64,
    /// An acknowledgement of a secret that was already the current one (a retried call).
    pub already_current: u64,
    pub expired: u64,
    pub refused_renewals: u64,
    pub refused_acknowledgements: u64,
}

pub(crate) mod counters_impl {
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) struct Cells {
        pub staged: AtomicU64,
        pub reissued: AtomicU64,
        pub promoted_by_ack: AtomicU64,
        pub promoted_by_hello: AtomicU64,
        pub already_current: AtomicU64,
        pub expired: AtomicU64,
        pub refused_renewals: AtomicU64,
        pub refused_acknowledgements: AtomicU64,
    }

    pub(super) static COUNTERS: Cells = Cells {
        staged: AtomicU64::new(0),
        reissued: AtomicU64::new(0),
        promoted_by_ack: AtomicU64::new(0),
        promoted_by_hello: AtomicU64::new(0),
        already_current: AtomicU64::new(0),
        expired: AtomicU64::new(0),
        refused_renewals: AtomicU64::new(0),
        refused_acknowledgements: AtomicU64::new(0),
    };

    pub(super) fn bump(cell: &AtomicU64) {
        cell.fetch_add(1, Ordering::Relaxed);
    }
}

/// The counters now.
#[cfg(test)]
pub(crate) fn counters() -> Counters {
    use std::sync::atomic::Ordering::Relaxed;
    Counters {
        staged: COUNTERS.staged.load(Relaxed),
        reissued: COUNTERS.reissued.load(Relaxed),
        promoted_by_ack: COUNTERS.promoted_by_ack.load(Relaxed),
        promoted_by_hello: COUNTERS.promoted_by_hello.load(Relaxed),
        already_current: COUNTERS.already_current.load(Relaxed),
        expired: COUNTERS.expired.load(Relaxed),
        refused_renewals: COUNTERS.refused_renewals.load(Relaxed),
        refused_acknowledgements: COUNTERS.refused_acknowledgements.load(Relaxed),
    }
}

use counters_impl::bump;

/// The proof of a call as the Hello proof the shared checker reads: the purpose label in the
/// `session_id` slot, the peer's nonce, timestamp and MAC.
fn as_hello(
    server_id: Uuid,
    purpose: &str,
    hmac_hex: &str,
    nonce_hex: &str,
    timestamp: i64,
) -> grpc::Hello {
    grpc::Hello {
        server_id: server_id.to_string(),
        session_id: purpose.to_string(),
        identity_hmac_hex: hmac_hex.to_string(),
        identity_nonce_hex: nonce_hex.to_string(),
        identity_timestamp: timestamp,
        ..Default::default()
    }
}

/// The secrets of a server row: the current one and the live (unexpired) pending one.
struct Secrets {
    current: Option<Vec<u8>>,
    pending: Option<Vec<u8>>,
}

async fn load(db: &Client, server_id: Uuid) -> Result<Option<Secrets>, Status> {
    let row = db
        .query_opt(
            "SELECT identity_secret, \
                    CASE WHEN pending_identity_expires_at > now() \
                         THEN pending_identity_secret END AS pending_secret \
             FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
        .map_err(db_status)?;
    Ok(row.map(|row| Secrets {
        current: row.get("identity_secret"),
        pending: row.get("pending_secret"),
    }))
}

/// Logs the cause of a refused call: the server id and a fixed word, never a value of the peer,
/// never a secret. The lines an outsider can repeat without knowing anything (an unknown id) go
/// through the same throttle as the Hello's.
fn log_refusal(call: &'static str, server_id: Uuid, cause: &'static str, outsider: bool) {
    if outsider {
        match UNKNOWN_SERVER_HELLO_WARN
            .admit(std::time::Instant::now(), UNKNOWN_SERVER_HELLO_WARN_WINDOW)
        {
            Some(_) => {}
            None => return,
        }
    }
    warn!(%server_id, call, cause, "rejecting an identity-authorised enrolment call");
}

fn refuse(
    state: &GrpcRuntimeState,
    peer: Option<&str>,
    call: &'static str,
    server_id: Uuid,
    cause: &'static str,
    outsider: bool,
) -> Status {
    let guard = &state.enrolment_guard;
    guard.record_peer_failure(peer, guard.now().1);
    if call == "MintCert" {
        bump(&COUNTERS.refused_renewals);
    } else {
        bump(&COUNTERS.refused_acknowledgements);
    }
    log_refusal(call, server_id, cause, outsider);
    fixed(Code::Unauthenticated, REFUSAL)
}

/// The proof check of one call: the fields' size cap, then the Hello's own checker against `key`.
fn check(key: Option<&[u8]>, server_id: Uuid, hello: &grpc::Hello) -> Result<(), IdentityCause> {
    if identity_fields_too_long(hello) {
        return Err(IdentityCause::FieldTooLong);
    }
    let (key, known) = match key {
        Some(key) => (key.to_vec(), true),
        None => (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false),
    };
    check_identity_proof(&key, known, server_id, hello, datetime::unix_now())
}

/// A renewal: `MintCert` authorised by the proof of the CURRENT identity secret. See the module
/// documentation.
pub(super) async fn renew(
    state: &Arc<GrpcRuntimeState>,
    request: &grpc::MintCertRequest,
    peer: Option<&str>,
) -> Result<grpc::MintCertResponse, Status> {
    const CALL: &str = "MintCert";
    let server_id = parse_uuid(&request.server_id, "[0x000C000C] invalid server_id")?;
    let guard = &state.enrolment_guard;
    if guard.peer_throttled(peer, guard.now().1) {
        // the answer of every refusal; nothing is looked at for a peer that used up its failures
        return Err(fixed(Code::Unauthenticated, REFUSAL));
    }
    let db = state.db().await?;
    let secrets = load(&db, server_id).await?;
    let hello = as_hello(
        server_id,
        MINT_PURPOSE,
        &request.identity_hmac_hex,
        &request.identity_nonce_hex,
        request.identity_timestamp,
    );
    let key = secrets.as_ref().and_then(|s| s.current.as_deref());
    if let Err(cause) = check(key, server_id, &hello) {
        let (word, outsider) = match (&secrets, cause) {
            (None, _) => ("unknown server", true),
            (Some(Secrets { current: None, .. }), _) => (
                "no identity secret (a legacy server: its first secret comes only from an admin reconnect OTP)",
                true,
            ),
            (Some(_), cause) => (cause.as_log(), false),
        };
        return Err(refuse(state, peer, CALL, server_id, word, outsider));
    }
    // a proof is good once (the Hello's memory of nonces; only a VERIFIED proof is remembered)
    if state
        .hello_replay
        .admit(
            server_id,
            &request.identity_nonce_hex,
            request.identity_timestamp,
        )
        .await
        .is_err()
    {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            IdentityCause::Replayed.as_log(),
            false,
        ));
    }
    // the owner gate (VEZHA-163), after the proof: an owner that may not run agents gets the
    // answer of a wrong proof
    if !server_owner_may_run_agents(&db, server_id).await? {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            "owner may not run agents",
            false,
        ));
    }
    let current = secrets
        .and_then(|s| s.current)
        .expect("a verified proof has a current secret");
    // an expired pending secret that is still stored goes (with its audit row) before a new one
    // is issued
    expire_server(&db, server_id).await?;
    drop(db);

    let ca = state.ca().await?;
    let minted = crate::ca::mint_agent_cert(&ca, server_id).map_err(|e| {
        error!(%server_id, ?e, "agent cert mint failed");
        fixed(Code::Internal, "[0x000C0011] cert minting failed")
    })?;
    let fresh: [u8; 32] = {
        use rand::RngCore;
        let mut buf = [0u8; 32];
        rand::rng().fill_bytes(&mut buf);
        buf
    };
    let db = state.db().await?;
    let row = db
        .query_opt(
            STAGE_PENDING_SQL,
            &[
                &server_id,
                &current.as_slice(),
                &(&fresh[..]),
                &(PENDING_TTL_SECS as f64),
            ],
        )
        .await
        .map_err(|err| {
            error!(%server_id, error = %crate::error_chain(&err), "stage the pending identity secret");
            fixed(Code::Internal, "[0x000C0012] persist identity secret")
        })?;
    // no row: the current secret changed between the proof and now (a promotion or an admin
    // reconnect), so the proof that was checked is no longer the server's secret
    let Some(row) = row else {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            "the current secret changed during the call",
            false,
        ));
    };
    let pending: Vec<u8> = row.get("pending_secret");
    let expires_epoch: f64 = row.get("expires_epoch");
    let reused: bool = row.get("reused");
    bump(if reused {
        &COUNTERS.reissued
    } else {
        &COUNTERS.staged
    });
    info!(
        %server_id,
        reissued = reused,
        "certificate renewed; the new identity secret is pending until acknowledged or first used"
    );
    Ok(grpc::MintCertResponse {
        client_cert_pem: minted.cert_pem.into_bytes(),
        client_key_pem: minted.key_pem.into_bytes(),
        ca_chain_pem: ca.cert_pem.clone().into_bytes(),
        not_before: Some(prost_types::Timestamp {
            seconds: minted.not_before.unix_timestamp(),
            nanos: minted.not_before.nanosecond() as i32,
        }),
        not_after: Some(prost_types::Timestamp {
            seconds: minted.not_after.unix_timestamp(),
            nanos: minted.not_after.nanosecond() as i32,
        }),
        serial: minted.serial_hex,
        identity_secret_hex: pending.iter().map(|b| format!("{b:02x}")).collect(),
        identity_secret_pending: true,
        identity_pending_expires_at: Some(prost_types::Timestamp {
            seconds: expires_epoch as i64,
            nanos: 0,
        }),
    })
}

/// Stages the pending secret of a renewal (`$1` server, `$2` the CURRENT secret the proof was
/// checked against: a compare-and-set, `$3` the fresh pending secret, `$4` its lifetime in
/// seconds). A live pending secret is KEPT (and returned: the retry of a lost response, and
/// concurrent renewals, end with one secret); an expired or absent one is replaced. One
/// statement: the stage and its `AgentCertRenew` audit row exist together (the audit insert needs
/// the server's cluster row, which a cluster deletion holds while its cascade waits for the
/// server: the update locks the cluster FIRST, as the enrolment mint does, VEZHA-167 QA).
const STAGE_PENDING_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET \
    pending_identity_secret = CASE WHEN pending_identity_secret IS NOT NULL \
                                    AND pending_identity_expires_at > now() \
                                   THEN pending_identity_secret ELSE $3 END, \
    pending_identity_expires_at = CASE WHEN pending_identity_secret IS NOT NULL \
                                        AND pending_identity_expires_at > now() \
                                       THEN pending_identity_expires_at \
                                       ELSE now() + make_interval(secs => $4) END \
  WHERE id = $1 AND identity_secret = $2 \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) \
         FOR KEY SHARE) IS NOT NULL \
  RETURNING id, cluster_id, pending_identity_secret, pending_identity_expires_at \
), audit AS ( \
  INSERT INTO audit_log \
    (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
  SELECT gen_random_uuid(), upd.cluster_id, 'Agent', upd.id, 'AgentCertRenew', 'Server', upd.id, \
         jsonb_build_object('serverId', upd.id::text, 'clusterId', upd.cluster_id::text, \
                            'pending', true, \
                            'reissued', upd.pending_identity_secret <> $3) \
  FROM upd \
  RETURNING id \
) \
SELECT upd.pending_identity_secret AS pending_secret, \
       extract(epoch FROM upd.pending_identity_expires_at)::float8 AS expires_epoch, \
       (upd.pending_identity_secret <> $3) AS reused \
FROM upd, (SELECT count(*) FROM audit) AS written";

/// Promotes the pending secret (`$2`, compare-and-set) of server `$1` to the current one, retiring
/// the old one, and writes the `AgentIdentityPromote` row (`$3`: how it was proven).
const PROMOTE_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET identity_secret = pending_identity_secret, \
                     pending_identity_secret = NULL, \
                     pending_identity_expires_at = NULL \
  WHERE id = $1 AND pending_identity_secret = $2 AND pending_identity_expires_at > now() \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) \
         FOR KEY SHARE) IS NOT NULL \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log \
    (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
  SELECT gen_random_uuid(), upd.cluster_id, 'Agent', upd.id, 'AgentIdentityPromote', 'Server', \
         upd.id, \
         jsonb_build_object('serverId', upd.id::text, 'clusterId', upd.cluster_id::text, \
                            'via', $3::text, 'previousSecretRetired', true) \
  FROM upd \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// Clears the expired pending secret of server `$1` and writes the `AgentIdentityExpire` row.
const EXPIRE_SQL: &str = "\
WITH upd AS ( \
  UPDATE servers SET pending_identity_secret = NULL, pending_identity_expires_at = NULL \
  WHERE id = $1 AND pending_identity_secret IS NOT NULL \
    AND (pending_identity_expires_at IS NULL OR pending_identity_expires_at <= now()) \
    AND (SELECT id FROM clusters \
         WHERE id = (SELECT cluster_id FROM servers WHERE id = $1) \
         FOR KEY SHARE) IS NOT NULL \
  RETURNING id, cluster_id \
), audit AS ( \
  INSERT INTO audit_log \
    (id, cluster_id, actor_type, actor_id, action, resource_type, resource_id, metadata) \
  SELECT gen_random_uuid(), upd.cluster_id, 'Agent', upd.id, 'AgentIdentityExpire', 'Server', \
         upd.id, \
         jsonb_build_object('serverId', upd.id::text, 'clusterId', upd.cluster_id::text) \
  FROM upd \
  RETURNING id \
) \
SELECT count(*)::bigint AS written FROM audit";

/// How a pending secret was proven, for the audit row and the counters.
#[derive(Clone, Copy)]
pub(crate) enum Via {
    Ack,
    Hello,
}

impl Via {
    fn word(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Hello => "hello",
        }
    }
}

/// Promotes `secret`, the pending secret of `server_id` that a proof just verified. True when
/// `secret` is the server's current secret afterwards (promoted by this call, or already promoted
/// by a concurrent acknowledgement or hello); false when there is nothing to promote (the pending
/// secret expired or was replaced, and `secret` is not the current one).
pub(crate) async fn promote(
    db: &Client,
    server_id: Uuid,
    secret: &[u8],
    via: Via,
) -> Result<bool, Status> {
    let row = db
        .query_one(PROMOTE_SQL, &[&server_id, &secret, &via.word()])
        .await
        .map_err(db_status)?;
    if row.get::<_, i64>("written") == 1 {
        bump(match via {
            Via::Ack => &COUNTERS.promoted_by_ack,
            Via::Hello => &COUNTERS.promoted_by_hello,
        });
        info!(%server_id, via = via.word(), "identity secret rotation promoted; the previous secret is retired");
        return Ok(true);
    }
    let current = db
        .query_opt(
            "SELECT 1 FROM servers WHERE id = $1 AND identity_secret = $2",
            &[&server_id, &secret],
        )
        .await
        .map_err(db_status)?;
    Ok(current.is_some())
}

/// Clears the expired pending secret of `server_id`, if it has one (with its audit row). True
/// when one was cleared.
pub(crate) async fn expire_server(db: &Client, server_id: Uuid) -> Result<bool, Status> {
    let row = db
        .query_one(EXPIRE_SQL, &[&server_id])
        .await
        .map_err(db_status)?;
    let cleared = row.get::<_, i64>("written") == 1;
    if cleared {
        bump(&COUNTERS.expired);
        info!(%server_id, "an unacknowledged pending identity secret expired");
    }
    Ok(cleared)
}

/// Expires every pending secret whose time has passed (at most [`SWEEP_BATCH`] per call). The
/// number cleared.
pub(crate) async fn sweep_expired(db: &Client) -> Result<u64, Status> {
    let rows = db
        .query(
            "SELECT id FROM servers WHERE pending_identity_secret IS NOT NULL \
             AND (pending_identity_expires_at IS NULL OR pending_identity_expires_at <= now()) \
             LIMIT $1",
            &[&SWEEP_BATCH],
        )
        .await
        .map_err(db_status)?;
    let mut cleared = 0;
    for row in rows {
        if expire_server(db, row.get("id")).await? {
            cleared += 1;
        }
    }
    Ok(cleared)
}

/// The sweeper of the enrollment server: every [`SWEEP_INTERVAL`] it expires the pending secrets
/// that passed their time. It ends with the guard.
pub(crate) fn spawn_sweeper(state: Arc<GrpcRuntimeState>) -> crate::alert_window::AbortOnDrop {
    crate::alert_window::AbortOnDrop(tokio::spawn(async move {
        let start = tokio::time::Instant::now() + SWEEP_INTERVAL;
        let mut tick = tokio::time::interval_at(start, SWEEP_INTERVAL);
        loop {
            tick.tick().await;
            let result = async {
                let db = state.db().await?;
                sweep_expired(&db).await
            }
            .await;
            if let Err(status) = result {
                debug!(code = ?status.code(), "identity rotation sweep failed; tried again at the next tick");
            }
        }
    }))
}

/// `AcknowledgeIdentityRotation`: the agent proves, with the NEW secret, that it received it.
/// The pending secret becomes the current one and the old one is retired. Idempotent: a retried
/// acknowledgement (the answer was lost) is proven with what is now the CURRENT secret and is
/// answered `promoted: true` again.
pub(super) async fn acknowledge(
    state: &Arc<GrpcRuntimeState>,
    request: &grpc::AcknowledgeIdentityRotationRequest,
    peer: Option<&str>,
) -> Result<grpc::AcknowledgeIdentityRotationResponse, Status> {
    const CALL: &str = "AcknowledgeIdentityRotation";
    let server_id = parse_uuid(&request.server_id, "[0x000C000C] invalid server_id")?;
    let guard = &state.enrolment_guard;
    if guard.peer_throttled(peer, guard.now().1) {
        return Err(fixed(Code::Unauthenticated, REFUSAL));
    }
    let db = state.db().await?;
    let secrets = load(&db, server_id).await?;
    let hello = as_hello(
        server_id,
        ACK_PURPOSE,
        &request.identity_hmac_hex,
        &request.identity_nonce_hex,
        request.identity_timestamp,
    );
    let pending = secrets.as_ref().and_then(|s| s.pending.clone());
    let current = secrets.as_ref().and_then(|s| s.current.clone());
    // both candidates are always computed (the same work whatever the row holds): the pending
    // secret proves a rotation in flight; the current one proves a rotation that already happened
    // (a retried acknowledgement), and counts only while no other rotation is pending
    let proven_pending = check(pending.as_deref(), server_id, &hello);
    let proven_current = check(current.as_deref(), server_id, &hello);
    let (via_pending, via_current) = (
        pending.is_some() && proven_pending.is_ok(),
        pending.is_none() && current.is_some() && proven_current.is_ok(),
    );
    if !(via_pending || via_current) {
        let (word, outsider) = match (&secrets, proven_current.err()) {
            (None, _) => ("unknown server", true),
            (Some(Secrets { current: None, .. }), _) => ("no identity secret", true),
            (Some(_), Some(cause)) => (cause.as_log(), false),
            (Some(_), None) => (
                "proof made with the current secret while a rotation is pending",
                false,
            ),
        };
        return Err(refuse(state, peer, CALL, server_id, word, outsider));
    }
    if state
        .hello_replay
        .admit(
            server_id,
            &request.identity_nonce_hex,
            request.identity_timestamp,
        )
        .await
        .is_err()
    {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            IdentityCause::Replayed.as_log(),
            false,
        ));
    }
    if !server_owner_may_run_agents(&db, server_id).await? {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            "owner may not run agents",
            false,
        ));
    }
    if via_current {
        bump(&COUNTERS.already_current);
        return Ok(grpc::AcknowledgeIdentityRotationResponse { promoted: true });
    }
    let pending = pending.expect("a pending proof has a pending secret");
    if !promote(&db, server_id, &pending, Via::Ack).await? {
        return Err(refuse(
            state,
            peer,
            CALL,
            server_id,
            "the pending secret expired or was replaced during the call",
            false,
        ));
    }
    Ok(grpc::AcknowledgeIdentityRotationResponse { promoted: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(
        token: &str,
        server: &str,
        hmac: &str,
        nonce: &str,
        ts: i64,
    ) -> grpc::MintCertRequest {
        grpc::MintCertRequest {
            bootstrap_token: token.to_string(),
            server_id: server.to_string(),
            identity_hmac_hex: hmac.to_string(),
            identity_nonce_hex: nonce.to_string(),
            identity_timestamp: ts,
        }
    }

    /// The request shape of every deployed agent (a token, nothing else), an empty request and a
    /// request that has a token AND proof fields are NOT renewals: they take the unchanged path.
    #[test]
    fn only_a_request_without_a_token_that_carries_a_proof_field_is_a_renewal() {
        assert!(!is_renewal_request(&request("tok", "", "", "", 0)));
        assert!(!is_renewal_request(&request("", "", "", "", 0)));
        assert!(!is_renewal_request(&request("tok", "srv", "ab", "cd", 1)));
        for renewal in [
            request("", "srv", "", "", 0),
            request("", "", "ab", "", 0),
            request("", "", "", "cd", 0),
            request("", "", "", "", 1),
        ] {
            assert!(is_renewal_request(&renewal), "{renewal:?}");
        }
    }

    #[test]
    fn the_purpose_labels_are_fixed_distinct_and_not_session_ids() {
        assert_eq!(MINT_PURPOSE, "mint_cert_v1");
        assert_eq!(ACK_PURPOSE, "mint_ack_v1");
        assert!(is_reserved_purpose(MINT_PURPOSE) && is_reserved_purpose(ACK_PURPOSE));
        assert!(!is_reserved_purpose(&Uuid::new_v4().to_string()));
        assert!(!is_reserved_purpose(""));
        // a label is no UUID, so no agent's own session id can collide with it
        assert!(Uuid::parse_str(MINT_PURPOSE).is_err() && Uuid::parse_str(ACK_PURPOSE).is_err());
    }

    /// The answer to every refusal is one fixed text with its own code, a pending secret lives 24
    /// hours, and no statement writes a secret into an audit row.
    #[test]
    fn the_refusal_is_one_fixed_text_and_a_pending_secret_lives_a_day() {
        assert!(REFUSAL.starts_with("[0x000C001A] "));
        assert_eq!(PENDING_TTL_SECS, 86_400);
        for sql in [STAGE_PENDING_SQL, PROMOTE_SQL, EXPIRE_SQL] {
            let metadata = sql
                .split("jsonb_build_object")
                .nth(1)
                .expect("an audit row");
            let metadata = metadata.split("FROM upd").next().unwrap();
            assert!(!metadata.contains("encode("), "{metadata}");
            assert!(
                !metadata
                    .replace("upd.pending_identity_secret <> $3", "")
                    .contains("secret"),
                "{metadata}"
            );
        }
    }
}
