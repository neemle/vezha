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
//!   scheme with its own payload prefix (VEZHA-178 TL F4): `HMAC-SHA256(identity_secret,
//!   "identity_mint_v1|{server_id}|{purpose}|{nonce}|{timestamp}")` (the Hello's is
//!   `identity_v1|...`), checked by the very function the Hello uses (`check_proof_kind`:
//!   constant-time comparison, the +-120 s window, the same work for an unknown server as for a
//!   wrong proof; the nonce must be 32 lowercase hex characters). The `session_id` slot holds a
//!   fixed PURPOSE label ([`MINT_PURPOSE`], [`ACK_PURPOSE`]) so a proof made for one call cannot
//!   be played in the other; no Hello can form a payload of these calls (another prefix), and a
//!   Hello with such a `session_id` is refused as well ([`is_reserved_purpose`], belt and
//!   braces). A verified proof's nonce is remembered (the Hello's `ReplayGuard`, which for these
//!   two calls FAILS CLOSED when its shared layer errors, VEZHA-178 TL F7): a proof is good once.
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

/// What the process has done with rotations (VEZHA-178 TL F15: compiled in production builds).
/// The counters of THIS process only: the enrollment and the ingress are separate processes, and
/// neither of those modes serves `/metrics`, so the enrollment's sweeper logs them with every
/// tick ([`log_counters`], structured fields, no secrets) and a test reads them as lower bounds.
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

    /// Adds one and returns the new total of the cell (for the log line of the site that bumps it).
    pub(super) fn bump(cell: &AtomicU64) -> u64 {
        cell.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// The counters now.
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

/// The proof check of one call: the fields' size cap, then the shared checker against `key`, with
/// the payload of the ENROLMENT calls (`identity_mint_v1|...`: a Hello's proof is no proof here,
/// VEZHA-178 TL F4).
fn check(key: Option<&[u8]>, server_id: Uuid, hello: &grpc::Hello) -> Result<(), IdentityCause> {
    if identity_fields_too_long(hello) {
        return Err(IdentityCause::FieldTooLong);
    }
    let (key, known) = match key {
        Some(key) => (key.to_vec(), true),
        None => (UNKNOWN_SERVER_PROOF_KEY.to_vec(), false),
    };
    check_proof_kind(
        ProofKind::Enrolment,
        &key,
        known,
        server_id,
        hello,
        datetime::unix_now(),
    )
}

/// The text of the answer when the shared replay layer cannot be asked (VEZHA-178 TL F7). Only a
/// caller whose proof VERIFIED gets it (the replay memory is asked after the proof), so it tells
/// an outsider nothing.
const REPLAY_LAYER_DOWN: &str = "[0x000C001B] replay protection is unavailable, try again later";

/// Remembers the verified proof of a call (a proof is good once) and FAILS CLOSED when the shared
/// replay layer cannot say (VEZHA-178 TL F7): a replayed renewal proof returns a private key and
/// the live pending secret, so unlike the Hello it is not admitted on the local cache alone.
async fn remember_proof(
    state: &GrpcRuntimeState,
    peer: Option<&str>,
    call: &'static str,
    server_id: Uuid,
    nonce: &str,
    timestamp: i64,
) -> Result<(), Status> {
    match state
        .hello_replay
        .admit_closed(server_id, nonce, timestamp)
        .await
    {
        Ok(()) => Ok(()),
        Err(crate::nonce_cache::Refused::Replayed) => Err(refuse(
            state,
            peer,
            call,
            server_id,
            IdentityCause::Replayed.as_log(),
            false,
        )),
        Err(crate::nonce_cache::Refused::SharedLayerUnavailable) => {
            warn!(%server_id, call, "an identity-authorised enrolment call is refused: the shared replay layer is unavailable (it fails closed)");
            Err(fixed(Code::Unavailable, REPLAY_LAYER_DOWN))
        }
    }
}

/// A renewal: `MintCert` authorised by the proof of the CURRENT identity secret. See the module
/// documentation.
pub(super) async fn renew(
    state: &Arc<GrpcRuntimeState>,
    request: &grpc::MintCertRequest,
    peer: Option<&str>,
    cert_headers: Option<&axum::http::HeaderMap>,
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
    // VEZHA-177: the forwarded client certificate (`CLIENT_CERT_MODE`; `None` when `off`), counted
    // in `observe`, refused in `enforce` with the answer of a wrong proof; before the nonce is
    // remembered, so a refused renewal burns no proof
    let mut presented_serial = None;
    if let Some(headers) = cert_headers {
        let check = state
            .client_cert_admits(&db, headers, server_id, CALL)
            .await;
        if !check.admitted {
            return Err(refuse(
                state,
                peer,
                CALL,
                server_id,
                "forwarded client certificate not verified and CLIENT_CERT_MODE=enforce",
                false,
            ));
        }
        presented_serial = check.serial_hex;
    }
    // a proof is good once (the Hello's memory of nonces; only a VERIFIED proof is remembered;
    // the shared layer fails CLOSED here)
    remember_proof(
        state,
        peer,
        CALL,
        server_id,
        &request.identity_nonce_hex,
        request.identity_timestamp,
    )
    .await?;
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
    #[cfg(test)]
    race_hook::pass(server_id, race_hook::BEFORE_STAGE).await;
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
    // VEZHA-177: where the forwarded certificate is looked at (`observe` / `enforce`), the serial
    // that was presented and the one that replaces it (the old one is not revoked)
    if cert_headers.is_some() {
        state
            .client_cert
            .log_renewal(server_id, presented_serial.as_deref(), &minted.serial_hex);
    }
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
pub(crate) const STAGE_PENDING_SQL: &str = "\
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
pub(crate) const PROMOTE_SQL: &str = "\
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
    #[cfg(test)]
    race_hook::pass(server_id, race_hook::BEFORE_PROMOTE).await;
    let row = db
        .query_one(PROMOTE_SQL, &[&server_id, &secret, &via.word()])
        .await
        .map_err(db_status)?;
    if row.get::<_, i64>("written") == 1 {
        let promoted_via_this_path = bump(match via {
            Via::Ack => &COUNTERS.promoted_by_ack,
            Via::Hello => &COUNTERS.promoted_by_hello,
        });
        // `promoted_by_hello` / `promoted_by_ack` are visible HERE: the ingress mode (which serves
        // the Hello) never runs the sweeper that logs the whole counter set, so the running total
        // of the path that promoted rides on this line (the counter's name is `promoted_by_<via>`)
        info!(%server_id, via = via.word(), promoted_via_this_path, "identity secret rotation promoted; the previous secret is retired");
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

/// Clears up to `$1` expired pending secrets in ONE statement and writes their
/// `AgentIdentityExpire` rows in the same statement (VEZHA-178 TL F5). `FOR UPDATE SKIP LOCKED`:
/// two replicas of the enrollment mode never take the same row (the second skips what the first
/// holds and does the rest), so a server is expired, and audited, once. The cluster row is locked
/// FIRST (`FOR KEY SHARE SKIP LOCKED` in the filter, before the row lock above it), as every
/// statement of this file does, so that the audit insert's foreign-key check never waits behind a
/// cluster deletion that waits for the server (a server whose cluster is being deleted is
/// skipped: it is going). No `ORDER BY`: the plan stops locking at the batch size.
const SWEEP_SQL: &str = "\
WITH due AS ( \
  SELECT s.id FROM servers s \
  WHERE s.pending_identity_secret IS NOT NULL \
    AND (s.pending_identity_expires_at IS NULL OR s.pending_identity_expires_at <= now()) \
    AND (SELECT c.id FROM clusters c WHERE c.id = s.cluster_id FOR KEY SHARE SKIP LOCKED) \
        IS NOT NULL \
  LIMIT $1 \
  FOR UPDATE OF s SKIP LOCKED \
), upd AS ( \
  UPDATE servers SET pending_identity_secret = NULL, pending_identity_expires_at = NULL \
  WHERE id IN (SELECT id FROM due) \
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

/// Expires up to `limit` pending secrets whose time has passed, in one statement ([`SWEEP_SQL`]).
/// The number cleared.
pub(crate) async fn sweep_expired(db: &Client, limit: i64) -> Result<u64, Status> {
    let row = db
        .query_one(SWEEP_SQL, &[&limit])
        .await
        .map_err(db_status)?;
    let cleared = u64::try_from(row.get::<_, i64>("written")).unwrap_or(0);
    if cleared > 0 {
        COUNTERS
            .expired
            .fetch_add(cleared, std::sync::atomic::Ordering::Relaxed);
        info!(
            cleared,
            "unacknowledged pending identity secrets expired (sweep)"
        );
    }
    Ok(cleared)
}

/// One tick of the sweeper: [`sweep_expired`] for [`SWEEP_BATCH`] servers, the connection and the
/// statement under the same bound as every other database step of the enrollment mode
/// (`within_db_bound_on`, `ENROLMENT_DB_CALL_TIMEOUT`: a database that never answers ends the
/// tick, condemns the connection and leaves the sweeper alive for the next one; VEZHA-178 TL F5).
pub(crate) async fn sweep_tick(state: &GrpcRuntimeState) -> Result<u64, Status> {
    within_db_bound_on(&state.business_db, state.db_call_limit, async {
        let db = state.db().await?;
        sweep_expired(&db, SWEEP_BATCH).await
    })
    .await
}

/// The rotation counters of this process as structured fields, one line (no secret, proof or
/// nonce: only numbers). Logged with every tick of the sweeper: neither the enrollment nor the
/// ingress mode serves `/metrics`, so this line is how an operator sees how rotations go.
pub(crate) fn log_counters(swept: Option<u64>, failed: bool) {
    let c = counters();
    info!(
        sweep_cleared = swept.unwrap_or(0),
        sweep_failed = failed,
        staged = c.staged,
        reissued = c.reissued,
        promoted_by_ack = c.promoted_by_ack,
        promoted_by_hello = c.promoted_by_hello,
        already_current = c.already_current,
        expired = c.expired,
        refused_renewals = c.refused_renewals,
        refused_acknowledgements = c.refused_acknowledgements,
        "identity rotation counters (this process, since its start)"
    );
}

/// The sweeper of the enrollment server: every [`SWEEP_INTERVAL`] it expires the pending secrets
/// that passed their time ([`sweep_tick`]) and logs the counters ([`log_counters`]). It ends with
/// the guard.
pub(crate) fn spawn_sweeper(state: Arc<GrpcRuntimeState>) -> crate::alert_window::AbortOnDrop {
    crate::alert_window::AbortOnDrop(tokio::spawn(async move {
        let start = tokio::time::Instant::now() + SWEEP_INTERVAL;
        let mut tick = tokio::time::interval_at(start, SWEEP_INTERVAL);
        loop {
            tick.tick().await;
            match sweep_tick(&state).await {
                Ok(cleared) => log_counters(Some(cleared), false),
                Err(status) => {
                    debug!(code = ?status.code(), "identity rotation sweep failed; tried again at the next tick");
                    log_counters(None, true);
                }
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
    remember_proof(
        state,
        peer,
        CALL,
        server_id,
        &request.identity_nonce_hex,
        request.identity_timestamp,
    )
    .await?;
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

/// TEST SEAM (VEZHA-178 TL F2): lets a test change the database BETWEEN the proof and the
/// statement that stores its consequence, to show that the compare-and-set of the statement (not
/// the order of two calls) is what refuses. A gate is armed for one server at one point; the call
/// of that server that reaches the point tells the test and waits for it to be released. No gate
/// armed (every other call, and every production build) passes at once.
#[cfg(test)]
pub(crate) mod race_hook {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tokio::sync::Notify;
    use uuid::Uuid;

    /// Between the checked proof of a renewal and the statement that stages its pending secret.
    pub(crate) const BEFORE_STAGE: &str = "before_stage";
    /// Between the checked proof of a pending secret and the statement that promotes it
    /// (an acknowledgement, or a Hello signed with the pending secret).
    pub(crate) const BEFORE_PROMOTE: &str = "before_promote";

    struct Gate {
        reached: Arc<Notify>,
        release: Arc<Notify>,
    }

    static GATES: Mutex<Option<HashMap<(Uuid, &'static str), Gate>>> = Mutex::new(None);

    /// The test's two ends of the gate: `reached` is notified when a call arrives at the point,
    /// `release` lets it go on.
    pub(crate) struct Armed {
        pub(crate) reached: Arc<Notify>,
        pub(crate) release: Arc<Notify>,
    }

    pub(crate) fn arm(server: Uuid, point: &'static str) -> Armed {
        let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert(
                (server, point),
                Gate {
                    reached: reached.clone(),
                    release: release.clone(),
                },
            );
        Armed { reached, release }
    }

    pub(crate) async fn pass(server: Uuid, point: &'static str) {
        let gate = GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .and_then(|gates| gates.remove(&(server, point)));
        if let Some(gate) = gate {
            gate.reached.notify_one();
            gate.release.notified().await;
        }
    }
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

    const KEY: &[u8] = b"a-secret-the-server-has-recorded";
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    /// The proof of `prefix` over the fields, computed here from the documented format.
    fn mac_of(prefix: &str, server: Uuid, slot: &str, nonce: &str, ts: i64) -> String {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(KEY).unwrap();
        mac.update(format!("{prefix}|{server}|{slot}|{nonce}|{ts}").as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn proof_call(server: Uuid, slot: &str, nonce: &str, ts: i64, hmac: String) -> grpc::Hello {
        as_hello(server, slot, &hmac, nonce, ts)
    }

    /// VEZHA-178 TL F4: a Hello's proof (`identity_v1|...`) is no proof of an enrolment call
    /// (`identity_mint_v1|...`) and the other way round, over the same fields, key and purpose.
    /// Planted failure: the enrolment check that uses the Hello's prefix accepts the Hello's proof.
    #[test]
    fn a_hello_proof_is_no_enrolment_proof_and_an_enrolment_proof_is_no_hello_proof() {
        let server = Uuid::new_v4();
        let now = datetime::unix_now();
        for purpose in [MINT_PURPOSE, ACK_PURPOSE] {
            let mint = proof_call(
                server,
                purpose,
                NONCE,
                now,
                mac_of("identity_mint_v1", server, purpose, NONCE, now),
            );
            let hello = proof_call(
                server,
                purpose,
                NONCE,
                now,
                mac_of("identity_v1", server, purpose, NONCE, now),
            );
            assert_eq!(check(Some(KEY), server, &mint), Ok(()), "{purpose}");
            assert_eq!(
                check(Some(KEY), server, &hello),
                Err(IdentityCause::ProofMismatch),
                "a Hello's proof as {purpose}"
            );
            assert_eq!(
                check_identity_proof(KEY, true, server, &hello, now),
                Ok(()),
                "the Hello check still accepts a Hello's proof"
            );
            assert_eq!(
                check_identity_proof(KEY, true, server, &mint, now),
                Err(IdentityCause::ProofMismatch),
                "an enrolment proof as a Hello ({purpose})"
            );
        }
        // the two prefixes are what the documentation says
        assert_eq!(ProofKind::Hello.prefix(), "identity_v1");
        assert_eq!(ProofKind::Enrolment.prefix(), "identity_mint_v1");
    }

    /// VEZHA-178 TL F4: whatever the MAC says, a nonce that is not exactly 32 lowercase hex
    /// characters and a session id with the payload's separator are refused, in both kinds of call
    /// (the nonce is the replay memory's key: `AB..` and `ab..` must not be two nonces, and
    /// `a|b` + `c` must not be `a` + `b|c`).
    #[test]
    fn a_nonce_that_is_not_32_lowercase_hex_or_a_session_id_with_a_separator_is_refused() {
        let server = Uuid::new_v4();
        let now = datetime::unix_now();
        let signed = |prefix: &str, slot: &str, nonce: &str| {
            proof_call(
                server,
                slot,
                nonce,
                now,
                mac_of(prefix, server, slot, nonce, now),
            )
        };
        // the good shapes pass in both kinds
        assert_eq!(
            check_identity_proof(
                KEY,
                true,
                server,
                &signed("identity_v1", "a-session", NONCE),
                now
            ),
            Ok(())
        );
        assert_eq!(
            check(
                Some(KEY),
                server,
                &signed("identity_mint_v1", MINT_PURPOSE, NONCE)
            ),
            Ok(())
        );
        for (label, nonce) in [
            ("upper case", "00112233445566778899AABBCCDDEEFF"),
            ("31 characters", "00112233445566778899aabbccddeef"),
            ("33 characters", "00112233445566778899aabbccddeeff0"),
            ("not hex", "0011223344556677889zaabbccddeeff"),
            ("empty-ish", "                                "),
            ("a separator", "00112233445566778899aabbccdd|eff"),
        ] {
            assert_eq!(
                check_identity_proof(
                    KEY,
                    true,
                    server,
                    &signed("identity_v1", "a-session", nonce),
                    now
                ),
                Err(IdentityCause::ProofMalformed),
                "a Hello with a nonce that is {label}"
            );
            assert_eq!(
                check(
                    Some(KEY),
                    server,
                    &signed("identity_mint_v1", MINT_PURPOSE, nonce)
                ),
                Err(IdentityCause::ProofMalformed),
                "an enrolment call with a nonce that is {label}"
            );
        }
        // a separator in the session id of a Hello (an enrolment call's purpose is a constant)
        for session in ["a|b", "|", &format!("{}|x", Uuid::new_v4())] {
            assert_eq!(
                check_identity_proof(
                    KEY,
                    true,
                    server,
                    &signed("identity_v1", session, NONCE),
                    now
                ),
                Err(IdentityCause::ProofMalformed),
                "session id {session:?}"
            );
        }
        // an ordinary session id (a UUID, or any text without the separator) is untouched
        for session in [Uuid::new_v4().to_string(), "fake-agent-session".to_string()] {
            assert_eq!(
                check_identity_proof(
                    KEY,
                    true,
                    server,
                    &signed("identity_v1", &session, NONCE),
                    now
                ),
                Ok(())
            );
        }
    }

    /// The answer to every refusal is one fixed text with its own code, a pending secret lives 24
    /// hours, and no statement writes a secret into an audit row.
    #[test]
    fn the_refusal_is_one_fixed_text_and_a_pending_secret_lives_a_day() {
        assert!(REFUSAL.starts_with("[0x000C001A] "));
        assert_eq!(PENDING_TTL_SECS, 86_400);
        for sql in [STAGE_PENDING_SQL, PROMOTE_SQL, EXPIRE_SQL, SWEEP_SQL] {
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
